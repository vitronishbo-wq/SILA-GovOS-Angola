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
    DEFAULT_MAX_AUDIO_BYTES,
    DEFAULT_MAX_IMAGE_BYTES,
    DEFAULT_MAX_PDF_BYTES,
    DEFAULT_MAX_VIDEO_BYTES,
    derive_asset_badges,
    derive_extraction_badges,
    evaluate_promotion_eligibility,
    validate_audio_magic,
    validate_image_magic,
    validate_pdf_bytes,
    validate_transcription_result,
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
        image_extractor: ImageMetadataExtractor | None = None,
        audio_extractor: AudioMetadataExtractor | None = None,
        video_extractor: VideoMetadataExtractor | None = None,
        transcriber: TranscriberPort | None = None,
        max_pdf_bytes: int = DEFAULT_MAX_PDF_BYTES,
        max_image_bytes: int = DEFAULT_MAX_IMAGE_BYTES,
        max_audio_bytes: int = DEFAULT_MAX_AUDIO_BYTES,
        max_video_bytes: int = DEFAULT_MAX_VIDEO_BYTES,
    ) -> None:
        self._blob_store = blob_store
        self._pdf_extractor = pdf_extractor
        self._ocr_engine = ocr_engine
        self._audit_port = audit_port
        self._job_port = job_port
        self._image_extractor = image_extractor
        self._audio_extractor = audio_extractor
        self._video_extractor = video_extractor
        self._transcriber = transcriber
        self._max_pdf_bytes = max_pdf_bytes
        self._max_image_bytes = max_image_bytes
        self._max_audio_bytes = max_audio_bytes
        self._max_video_bytes = max_video_bytes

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
        object_key: str | None = None
        pre_existing = False
        try:
            preliminary_key = f"{original_sha256[:2]}/{original_sha256}"
            pre_existing = bool(self._blob_store.exists(object_key=preliminary_key))
            written = self._blob_store.put(data=pdf_bytes, expected_sha256=original_sha256)
            object_key = written.object_key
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
            if object_key is not None and not pre_existing:
                self._compensate_blob(object_key)
            # Fail-closed: never silently swallow MEDIA_STORAGE_FAILED audit errors.
            self._audit_port.record(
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

        try:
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
        except Exception:
            if object_key is not None and not pre_existing:
                self._compensate_blob(object_key)
            raise

        # 4. Track job via existing task_jobs contract (if injected).
        job_id: str | None = None
        job_finalized = False
        try:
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

            # Record mandatory extraction audit BEFORE finalizing the job / registering asset.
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
                job_finalized = True
        except Exception as exc:
            if self._job_port is not None and job_id is not None and not job_finalized:
                self._job_port.update_job(
                    job_id=job_id,
                    status="failed",
                    progress=100,
                    error=getattr(exc, "code", exc.__class__.__name__),
                )
            if object_key is not None and not pre_existing:
                self._compensate_blob(object_key)
            raise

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
            media_kind="PDF",
            ocr_status=(
                extraction.extraction_status
                if extraction.error_code in {"OCR_ENGINE_NOT_CONFIGURED", "OCR_NOT_CONFIGURED", "OCR_UNAVAILABLE"}
                else None
            ),
            image_metadata=None,
        )

    def ingest_and_inspect_image(
        self,
        *,
        filename: str,
        image_bytes: bytes,
        actor: str,
        asset_origin: AssetOrigin = AssetOrigin.ORIGINAL,
        classification_rank: int = 1,
        asset_id: str | None = None,
    ) -> MediaPipelineOutcome:
        """Validate image headers/bounds BEFORE storage, persist ephemerally, audit fail-closed, and report honest OCR status."""
        if self._image_extractor is None:
            raise RuntimeError("image_extractor não configurado.")
        if not (1 <= classification_rank <= 4):
            raise ValueError("classification_rank deve estar entre 1 e 4.")

        resolved_asset_id = asset_id or f"asset-{uuid.uuid4().hex}"
        received_at = _utc_now_iso()

        # 1. Magic-byte, size, header, decompression-bomb, and multi-page check BEFORE writing any bytes.
        validate_image_magic(image_bytes, max_bytes=self._max_image_bytes)
        original_sha256 = hashlib.sha256(image_bytes).hexdigest()
        meta = self._image_extractor.inspect_image(
            asset_id=resolved_asset_id,
            image_bytes=image_bytes,
            expected_sha256=original_sha256,
        )

        # 2. Record mandatory MEDIA_RECEIVED audit event (fail-closed BEFORE writing bytes).
        self._audit_port.record(
            CustodyAuditRecord(
                event="MEDIA_RECEIVED",
                actor=actor,
                outcome="ALLOWED",
                asset_id=resolved_asset_id,
                detail=(
                    f"Imagem recebida (origin={asset_origin.value}, format={meta.format.value}, "
                    f"size={meta.width}x{meta.height}, pages={meta.page_count}, "
                    f"bytes={len(image_bytes)}, sha256={original_sha256})."
                ),
                timestamp_utc=received_at,
            )
        )

        # 3. Store bytes ephemerally with atomic write + SHA-256 read-back verification.
        object_key: str | None = None
        pre_existing = False
        try:
            preliminary_key = f"{original_sha256[:2]}/{original_sha256}"
            pre_existing = bool(self._blob_store.exists(object_key=preliminary_key))
            written = self._blob_store.put(data=image_bytes, expected_sha256=original_sha256)
            object_key = written.object_key
            if not written.read_back_verified or written.sha256 != original_sha256:
                raise BlobIntegrityError(
                    "Armazenamento não confirmou read-back SHA-256 válido.",
                    code="READ_BACK_UNVERIFIED",
                )
            retrieved = self._blob_store.get(
                object_key=written.object_key,
                expected_sha256=original_sha256,
            )
            if retrieved.sha256 != original_sha256 or retrieved.byte_size != len(image_bytes):
                raise BlobIntegrityError(
                    "Recuperação da imagem armazenada falhou na verificação de integridade.",
                    code="READ_BACK_SHA256_MISMATCH",
                )
        except BlobStorageError as exc:
            if object_key is not None and not pre_existing:
                self._compensate_blob(object_key)
            self._audit_port.record(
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
            byte_size=len(image_bytes),
            mime_verified=meta.mime_type,
            classification_rank=classification_rank,
            received_at=received_at,
            created_by=actor,
        )

        try:
            self._audit_port.record(
                CustodyAuditRecord(
                    event="MEDIA_STORED",
                    actor=actor,
                    outcome="ALLOWED",
                    asset_id=asset.asset_id,
                    detail=(
                        f"Armazenamento confirmado (status={asset.storage_status.value}, "
                        f"backend={asset.storage_backend}, mime={meta.mime_type}, sha256={asset.sha256})."
                    ),
                    timestamp_utc=_utc_now_iso(),
                )
            )
        except Exception:
            if object_key is not None and not pre_existing:
                self._compensate_blob(object_key)
            raise

        # 4. Track job via existing task_jobs contract + honest OCR evaluation.
        job_id: str | None = None
        job_finalized = False
        try:
            if self._job_port is not None:
                job = self._job_port.create_job(job_type="media.image.inspect", actor=actor)
                job_id = job.job_id
                self._job_port.update_job(job_id=job_id, status="running", progress=25)

            page_numbers = tuple(range(1, meta.page_count + 1))
            ocr = self._ocr_engine.ocr_pages(
                asset_id=asset.asset_id,
                pdf_bytes=retrieved.data,
                expected_sha256=original_sha256,
                page_numbers=page_numbers,
            )
            extraction = ExtractionResult(
                source_asset_id=asset.asset_id,
                source_sha256=original_sha256,
                extractor_mode=ocr.extractor_mode,
                extraction_status=ocr.extraction_status,
                extractor_name=ocr.extractor_name,
                extractor_version=ocr.extractor_version,
                pages=ocr.pages,
                page_count=meta.page_count,
                extracted_char_count=sum(p.char_count for p in ocr.pages),
                processed_at=ocr.processed_at,
                error_code=ocr.error_code or "OCR_ENGINE_NOT_CONFIGURED",
                error_detail=ocr.error_detail or "Motor de OCR não configurado neste ambiente.",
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
                        f"mediaKind=IMAGE format={meta.format.value} "
                        f"size={meta.width}x{meta.height} pages={meta.page_count} "
                        f"ocrMode={extraction.extractor_mode.value} ocrStatus={extraction.extraction_status.value}."
                    ),
                    timestamp_utc=_utc_now_iso(),
                )
            )

            if self._job_port is not None and job_id is not None:
                final_job_status = _job_status_for_extraction(extraction.extraction_status)
                self._job_port.update_job(
                    job_id=job_id,
                    status=final_job_status,
                    progress=100,
                    error=extraction.error_code,
                    result_summary=(
                        f"kind=IMAGE format={meta.format.value} "
                        f"size={meta.width}x{meta.height} pages={meta.page_count} "
                        f"ocr={extraction.extraction_status.value}"
                    ),
                )
                job_finalized = True
        except Exception as exc:
            if self._job_port is not None and job_id is not None and not job_finalized:
                self._job_port.update_job(
                    job_id=job_id,
                    status="failed",
                    progress=100,
                    error=getattr(exc, "code", exc.__class__.__name__),
                )
            if object_key is not None and not pre_existing:
                self._compensate_blob(object_key)
            raise

        provenance = Provenance(
            source_asset_id=asset.asset_id,
            sha256=asset.sha256,
            extractor_name=extraction.extractor_name,
            extractor_version=extraction.extractor_version,
            processed_at=extraction.processed_at,
            byte_size=asset.byte_size,
            mime_verified=asset.mime_verified,
            notes="SHA-256 identifica os bytes; metadados EXIF sanitizados; OCR não configurado.",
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
            media_kind="IMAGE",
            ocr_status=extraction.extraction_status,
            image_metadata=meta,
        )

    def ingest_and_inspect_audio(
        self,
        *,
        filename: str,
        audio_bytes: bytes,
        actor: str,
        asset_origin: AssetOrigin = AssetOrigin.ORIGINAL,
        classification_rank: int = 1,
        asset_id: str | None = None,
    ) -> MediaPipelineOutcome:
        """Validate audio headers/duration BEFORE storage, persist ephemerally, audit fail-closed, and report honest transcription status."""
        if self._audio_extractor is None:
            raise RuntimeError("audio_extractor não configurado.")
        if self._transcriber is None:
            raise RuntimeError("transcriber não configurado.")
        if not (1 <= classification_rank <= 4):
            raise ValueError("classification_rank deve estar entre 1 e 4.")

        resolved_asset_id = asset_id or f"asset-{uuid.uuid4().hex}"
        received_at = _utc_now_iso()

        # 1. Magic-byte, size, header, and duration validation BEFORE writing any bytes.
        validate_audio_magic(audio_bytes, max_bytes=self._max_audio_bytes)
        original_sha256 = hashlib.sha256(audio_bytes).hexdigest()
        meta = self._audio_extractor.inspect_audio(
            asset_id=resolved_asset_id,
            audio_bytes=audio_bytes,
            expected_sha256=original_sha256,
        )

        # 2. Record mandatory MEDIA_RECEIVED audit event (fail-closed BEFORE writing bytes).
        self._audit_port.record(
            CustodyAuditRecord(
                event="MEDIA_RECEIVED",
                actor=actor,
                outcome="ALLOWED",
                asset_id=resolved_asset_id,
                detail=(
                    f"Áudio recebido (origin={asset_origin.value}, format={meta.format.value}, "
                    f"duration={meta.duration_seconds}, sampleRate={meta.sample_rate_hz}, "
                    f"channels={meta.channels}, codec={meta.codec}, bytes={len(audio_bytes)}, "
                    f"sha256={original_sha256})."
                ),
                timestamp_utc=received_at,
            )
        )

        # 3. Store bytes ephemerally with atomic write + SHA-256 read-back verification.
        object_key: str | None = None
        pre_existing = False
        try:
            preliminary_key = f"{original_sha256[:2]}/{original_sha256}"
            pre_existing = bool(self._blob_store.exists(object_key=preliminary_key))
            written = self._blob_store.put(data=audio_bytes, expected_sha256=original_sha256)
            object_key = written.object_key
            if not written.read_back_verified or written.sha256 != original_sha256:
                raise BlobIntegrityError(
                    "Armazenamento não confirmou read-back SHA-256 válido.",
                    code="READ_BACK_UNVERIFIED",
                )
            retrieved = self._blob_store.get(
                object_key=written.object_key,
                expected_sha256=original_sha256,
            )
            if retrieved.sha256 != original_sha256 or retrieved.byte_size != len(audio_bytes):
                raise BlobIntegrityError(
                    "Recuperação do áudio armazenado falhou na verificação de integridade.",
                    code="READ_BACK_SHA256_MISMATCH",
                )
        except BlobStorageError as exc:
            if object_key is not None and not pre_existing:
                self._compensate_blob(object_key)
            self._audit_port.record(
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
            byte_size=len(audio_bytes),
            mime_verified=meta.mime_type,
            classification_rank=classification_rank,
            received_at=received_at,
            created_by=actor,
        )

        try:
            self._audit_port.record(
                CustodyAuditRecord(
                    event="MEDIA_STORED",
                    actor=actor,
                    outcome="ALLOWED",
                    asset_id=asset.asset_id,
                    detail=(
                        f"Armazenamento confirmado (status={asset.storage_status.value}, "
                        f"backend={asset.storage_backend}, mime={meta.mime_type}, sha256={asset.sha256})."
                    ),
                    timestamp_utc=_utc_now_iso(),
                )
            )
        except Exception:
            if object_key is not None and not pre_existing:
                self._compensate_blob(object_key)
            raise

        # 4. Track job via existing task_jobs contract + honest fail-closed transcription check.
        job_id: str | None = None
        job_finalized = False
        try:
            if self._job_port is not None:
                job = self._job_port.create_job(job_type="media.audio.inspect", actor=actor)
                job_id = job.job_id
                self._job_port.update_job(job_id=job_id, status="running", progress=25)

            tx = self._transcriber.transcribe(
                asset_id=asset.asset_id,
                media_bytes=retrieved.data,
                expected_sha256=original_sha256,
            )
            validate_transcription_result(tx)
            extraction = ExtractionResult(
                source_asset_id=asset.asset_id,
                source_sha256=original_sha256,
                extractor_mode=tx.extractor_mode,
                extraction_status=tx.extraction_status,
                extractor_name=tx.extractor_name,
                extractor_version=tx.extractor_version,
                pages=(),
                page_count=0,
                extracted_char_count=0,
                processed_at=tx.processed_at,
                error_code=tx.error_code or "TRANSCRIPTION_ENGINE_NOT_CONFIGURED",
                error_detail=tx.error_detail or "Motor de transcrição não configurado neste ambiente.",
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
                        f"mediaKind=audio format={meta.format.value} "
                        f"duration={meta.duration_seconds} sampleRate={meta.sample_rate_hz} "
                        f"channels={meta.channels} codec={meta.codec} "
                        f"txMode={extraction.extractor_mode.value} txStatus={extraction.extraction_status.value}."
                    ),
                    timestamp_utc=_utc_now_iso(),
                )
            )

            if self._job_port is not None and job_id is not None:
                final_job_status = _job_status_for_extraction(extraction.extraction_status)
                self._job_port.update_job(
                    job_id=job_id,
                    status=final_job_status,
                    progress=100,
                    error=extraction.error_code,
                    result_summary=(
                        f"kind=audio format={meta.format.value} "
                        f"duration={meta.duration_seconds} sampleRate={meta.sample_rate_hz} "
                        f"channels={meta.channels} codec={meta.codec} "
                        f"transcription={extraction.extraction_status.value}"
                    ),
                )
                job_finalized = True
        except Exception as exc:
            if self._job_port is not None and job_id is not None and not job_finalized:
                self._job_port.update_job(
                    job_id=job_id,
                    status="failed",
                    progress=100,
                    error=getattr(exc, "code", exc.__class__.__name__),
                )
            if object_key is not None and not pre_existing:
                self._compensate_blob(object_key)
            raise

        provenance = Provenance(
            source_asset_id=asset.asset_id,
            sha256=asset.sha256,
            extractor_name=extraction.extractor_name,
            extractor_version=extraction.extractor_version,
            processed_at=extraction.processed_at,
            byte_size=asset.byte_size,
            mime_verified=asset.mime_verified,
            notes="SHA-256 identifica os bytes; metadados de áudio reais; transcrição não configurada.",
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
            media_kind="audio",
            ocr_status=None,
            image_metadata=None,
            transcription_status=extraction.extraction_status,
            audio_metadata=meta,
            transcription_segments=tx.segments,
        )

    def ingest_and_inspect_video(
        self,
        *,
        filename: str,
        video_bytes: bytes,
        actor: str,
        asset_origin: AssetOrigin = AssetOrigin.ORIGINAL,
        classification_rank: int = 1,
        asset_id: str | None = None,
    ) -> MediaPipelineOutcome:
        """Validate, store ephemerally with read-back SHA-256, audit fail-closed, and inspect video."""
        if self._video_extractor is None:
            raise RuntimeError("video_extractor não configurado.")
        if self._transcriber is None:
            raise RuntimeError("transcriber não configurado.")
        if not (1 <= classification_rank <= 4):
            raise ValueError("classification_rank deve estar entre 1 e 4.")

        resolved_asset_id = asset_id or f"asset-{uuid.uuid4().hex}"
        received_at = _utc_now_iso()

        # 1. Magic-byte, size, container/header, resolution, stream, and duration validation BEFORE writing bytes.
        validate_video_magic(video_bytes, max_bytes=self._max_video_bytes)
        original_sha256 = hashlib.sha256(video_bytes).hexdigest()
        meta = self._video_extractor.inspect_video(
            asset_id=resolved_asset_id,
            video_bytes=video_bytes,
            expected_sha256=original_sha256,
        )

        # 2. Mandatory fail-closed MEDIA_RECEIVED audit BEFORE writing any bytes.
        self._audit_port.record(
            CustodyAuditRecord(
                event="MEDIA_RECEIVED",
                actor=actor,
                outcome="ALLOWED",
                asset_id=resolved_asset_id,
                detail=(
                    f"Vídeo recebido (origin={asset_origin.value}, format={meta.format.value}, "
                    f"duration={meta.duration_seconds}, size={meta.width}x{meta.height}, "
                    f"fps={meta.frame_rate}, vcodec={meta.video_codec}, acodec={meta.audio_codec}, "
                    f"streams={meta.stream_count}, bytes={len(video_bytes)}, sha256={original_sha256})."
                ),
                timestamp_utc=received_at,
            )
        )

        # 3. Store bytes ephemerally with atomic write + SHA-256 read-back verification.
        object_key: str | None = None
        pre_existing = False
        try:
            preliminary_key = f"{original_sha256[:2]}/{original_sha256}"
            pre_existing = bool(self._blob_store.exists(object_key=preliminary_key))
            written = self._blob_store.put(data=video_bytes, expected_sha256=original_sha256)
            object_key = written.object_key
            if not written.read_back_verified or written.sha256 != original_sha256:
                raise BlobIntegrityError(
                    "Armazenamento não confirmou read-back SHA-256 válido.",
                    code="READ_BACK_UNVERIFIED",
                )
            retrieved = self._blob_store.get(
                object_key=written.object_key,
                expected_sha256=original_sha256,
            )
            if retrieved.sha256 != original_sha256 or retrieved.byte_size != len(video_bytes):
                raise BlobIntegrityError(
                    "Recuperação do vídeo armazenado falhou na verificação de integridade.",
                    code="READ_BACK_SHA256_MISMATCH",
                )
        except BlobStorageError as exc:
            if object_key is not None and not pre_existing:
                self._compensate_blob(object_key)
            self._audit_port.record(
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
            byte_size=len(video_bytes),
            mime_verified=meta.mime_type,
            classification_rank=classification_rank,
            received_at=received_at,
            created_by=actor,
        )

        try:
            self._audit_port.record(
                CustodyAuditRecord(
                    event="MEDIA_STORED",
                    actor=actor,
                    outcome="ALLOWED",
                    asset_id=asset.asset_id,
                    detail=(
                        f"Armazenamento confirmado (status={asset.storage_status.value}, "
                        f"backend={asset.storage_backend}, mime={meta.mime_type}, sha256={asset.sha256})."
                    ),
                    timestamp_utc=_utc_now_iso(),
                )
            )
        except Exception:
            if object_key is not None and not pre_existing:
                self._compensate_blob(object_key)
            raise

        # 4. Track job via existing task_jobs contract + honest unconfigured transcription & OCR checks.
        job_id: str | None = None
        job_finalized = False
        try:
            if self._job_port is not None:
                job = self._job_port.create_job(job_type="media.video.inspect", actor=actor)
                job_id = job.job_id
                self._job_port.update_job(job_id=job_id, status="running", progress=25)

            tx = self._transcriber.transcribe(
                asset_id=asset.asset_id,
                media_bytes=retrieved.data,
                expected_sha256=original_sha256,
            )
            validate_transcription_result(tx)
            ocr = self._ocr_engine.ocr_pages(
                asset_id=asset.asset_id,
                pdf_bytes=retrieved.data,
                expected_sha256=original_sha256,
                page_numbers=(),
            )
            extraction = ExtractionResult(
                source_asset_id=asset.asset_id,
                source_sha256=original_sha256,
                extractor_mode=tx.extractor_mode,
                extraction_status=tx.extraction_status,
                extractor_name=tx.extractor_name,
                extractor_version=tx.extractor_version,
                pages=(),
                page_count=0,
                extracted_char_count=0,
                processed_at=tx.processed_at,
                error_code=tx.error_code or "TRANSCRIPTION_ENGINE_NOT_CONFIGURED",
                error_detail=tx.error_detail or "Motor de transcrição não configurado neste ambiente.",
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
                        f"mediaKind=VIDEO format={meta.format.value} "
                        f"duration={meta.duration_seconds} size={meta.width}x{meta.height} "
                        f"fps={meta.frame_rate} vcodec={meta.video_codec} acodec={meta.audio_codec} "
                        f"streams={meta.stream_count} txStatus={extraction.extraction_status.value} "
                        f"ocrStatus={ocr.extraction_status.value}."
                    ),
                    timestamp_utc=_utc_now_iso(),
                )
            )

            if self._job_port is not None and job_id is not None:
                final_job_status = _job_status_for_extraction(extraction.extraction_status)
                self._job_port.update_job(
                    job_id=job_id,
                    status=final_job_status,
                    progress=100,
                    error=extraction.error_code,
                    result_summary=(
                        f"kind=VIDEO format={meta.format.value} "
                        f"duration={meta.duration_seconds} size={meta.width}x{meta.height} "
                        f"streams={meta.stream_count} transcription={extraction.extraction_status.value} "
                        f"ocr={ocr.extraction_status.value}"
                    ),
                )
                job_finalized = True
        except Exception as exc:
            if self._job_port is not None and job_id is not None and not job_finalized:
                self._job_port.update_job(
                    job_id=job_id,
                    status="failed",
                    progress=100,
                    error=getattr(exc, "code", exc.__class__.__name__),
                )
            if object_key is not None and not pre_existing:
                self._compensate_blob(object_key)
            raise

        provenance = Provenance(
            source_asset_id=asset.asset_id,
            sha256=asset.sha256,
            extractor_name=extraction.extractor_name,
            extractor_version=extraction.extractor_version,
            processed_at=extraction.processed_at,
            byte_size=asset.byte_size,
            mime_verified=asset.mime_verified,
            notes="SHA-256 identifica os bytes; metadados de vídeo reais; transcrição e OCR não configurados.",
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
            media_kind="VIDEO",
            ocr_status=ocr.extraction_status,
            image_metadata=None,
            transcription_status=extraction.extraction_status,
            audio_metadata=None,
            video_metadata=meta,
            transcription_segments=tx.segments,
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

    def _compensate_blob(self, object_key: str) -> None:
        delete_fn = getattr(self._blob_store, "delete", None)
        if callable(delete_fn):
            delete_fn(object_key=object_key)

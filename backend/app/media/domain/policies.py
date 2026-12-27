"""Pure domain policies for badge derivation, validation, isolation, and promotion guards."""

from __future__ import annotations

from .contracts import (
    AssetOrigin,
    ExtractionResult,
    ExtractionStatus,
    ExtractorMode,
    InvalidPdfError,
    MediaAsset,
    MediaBadge,
    MediaDomainError,
    PromotionCheckDecision,
    PromotionCheckRequest,
    StorageStatus,
    TranscriptionResult,
)

DEFAULT_MAX_PDF_BYTES = 25 * 1024 * 1024
_PDF_MAGIC = b"%PDF-"
_HEX_CHARS = frozenset("0123456789abcdef")


def is_valid_sha256_hex(value: object) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    return all(ch in _HEX_CHARS for ch in value)


def validate_pdf_bytes(data: bytes, *, max_bytes: int = DEFAULT_MAX_PDF_BYTES) -> None:
    """Validate raw PDF payload strictly by magic bytes and byte bounds."""
    if not isinstance(data, (bytes, bytearray)):
        raise InvalidPdfError("Conteúdo PDF inválido (tipo de dados não suportado).")
    if len(data) == 0:
        raise InvalidPdfError("Ficheiro PDF vazio.", code="EMPTY_PDF")
    if len(data) > max_bytes:
        raise InvalidPdfError(
            f"Ficheiro PDF excede o limite máximo permitido ({max_bytes} bytes).",
            code="PDF_TOO_LARGE",
        )
    if not bytes(data).startswith(_PDF_MAGIC):
        raise InvalidPdfError(
            "Assinatura binária inválida: esperado cabeçalho %PDF-.",
            code="INVALID_PDF_MAGIC",
        )


def derive_asset_badges(
    asset_origin: AssetOrigin,
    storage_status: StorageStatus,
) -> tuple[MediaBadge, ...]:
    """Derive badges strictly from the asset's own origin and storage status.

    Never mixes extractor mode into asset badges (e.g. an ORIGINAL PDF processed
    by a DEMO extractor never receives FICTÍCIO).
    """
    badges: list[MediaBadge] = []
    if asset_origin == AssetOrigin.SYNTHETIC:
        badges.append(MediaBadge.FICTICIO)
    if storage_status == StorageStatus.EPHEMERAL:
        badges.append(MediaBadge.TEMPORARIO)
    elif storage_status == StorageStatus.FAILED:
        badges.append(MediaBadge.INDISPONIVEL)
    return tuple(badges)


def derive_extraction_badges(
    extractor_mode: ExtractorMode,
    extraction_status: ExtractionStatus,
) -> tuple[MediaBadge, ...]:
    """Derive badges strictly from extraction mode and outcome."""
    badges: list[MediaBadge] = []
    if extractor_mode == ExtractorMode.DEMO:
        badges.append(MediaBadge.SIMULADO)
    if extraction_status in (
        ExtractionStatus.NOT_CONFIGURED,
        ExtractionStatus.UNAVAILABLE,
        ExtractionStatus.FAILED,
    ):
        badges.append(MediaBadge.INDISPONIVEL)
    return tuple(badges)


def is_eligible_for_operational_search(
    asset: MediaAsset,
    extraction: ExtractionResult | None,
) -> bool:
    """Keep synthetic assets and demo/simulated extractions out of operational search."""
    if asset.asset_origin != AssetOrigin.ORIGINAL:
        return False
    if asset.storage_status == StorageStatus.FAILED:
        return False
    if extraction is not None and extraction.extractor_mode == ExtractorMode.DEMO:
        return False
    return True


def validate_transcription_result(result: TranscriptionResult) -> None:
    """Prevent fabricated timestamps, speakers, or confidence on unverified/demo outputs."""
    if result.extractor_mode in (ExtractorMode.DEMO, ExtractorMode.NONE) and result.segments:
        raise MediaDomainError(
            "FABRICATED_TRANSCRIPTION_FORBIDDEN",
            "É proibido emitir segmentos, timestamps, locutores ou confiança em adaptador DEMO/NONE.",
        )
    if (
        result.extraction_status
        in (
            ExtractionStatus.NOT_CONFIGURED,
            ExtractionStatus.UNAVAILABLE,
            ExtractionStatus.FAILED,
        )
        and result.segments
    ):
        raise MediaDomainError(
            "FABRICATED_TRANSCRIPTION_FORBIDDEN",
            "É proibido emitir segmentos quando o motor de transcrição está indisponível ou não configurado.",
        )


def evaluate_promotion_eligibility(req: PromotionCheckRequest) -> PromotionCheckDecision:
    """Fail-closed pure policy check for asset promotion.

    Stage 1 does NOT implement effective promotion; even when every precondition
    is satisfied, this function explicitly refuses execution with
    `PROMOTION_NOT_ENABLED_IN_STAGE_1`.
    """
    if req.asset.storage_status != StorageStatus.PERSISTED:
        return PromotionCheckDecision(
            allowed=False,
            reason_code="PROMOTION_REQUIRES_PERSISTED_STORAGE",
            detail="Promoção bloqueada: requer armazenamento persistente confirmado (read-back).",
        )
    if not req.actor_authorized:
        return PromotionCheckDecision(
            allowed=False,
            reason_code="PROMOTION_UNAUTHORIZED",
            detail="Promoção bloqueada: autorização efectiva ausente.",
        )
    if not req.human_validated or not (req.validator_actor or "").strip():
        return PromotionCheckDecision(
            allowed=False,
            reason_code="PROMOTION_REQUIRES_HUMAN_VALIDATION",
            detail="Promoção bloqueada: validação humana explícita obrigatória.",
        )
    if req.required_classification_rank < req.asset.classification_rank:
        return PromotionCheckDecision(
            allowed=False,
            reason_code="PROMOTION_CLASSIFICATION_DOWNGRADE_FORBIDDEN",
            detail="Promoção bloqueada: rebaixamento de classificação não permitido.",
        )
    if req.actor_max_rank < req.required_classification_rank:
        return PromotionCheckDecision(
            allowed=False,
            reason_code="PROMOTION_CLEARANCE_INSUFFICIENT",
            detail="Promoção bloqueada: credenciação insuficiente para a classificação exigida.",
        )
    return PromotionCheckDecision(
        allowed=False,
        reason_code="PROMOTION_NOT_ENABLED_IN_STAGE_1",
        detail="Promoção efectiva não implementada na Etapa 1 (apenas fundação vertical PDF).",
    )

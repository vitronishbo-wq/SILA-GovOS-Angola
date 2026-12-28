"""Pure domain policies for badge derivation, validation, isolation, and promotion guards."""

from __future__ import annotations

from .contracts import (
    AssetOrigin,
    AudioFormat,
    ExtractionResult,
    ExtractionStatus,
    ExtractorMode,
    ImageFormat,
    InvalidAudioError,
    InvalidImageError,
    InvalidPdfError,
    InvalidVideoError,
    MediaAsset,
    MediaBadge,
    MediaDomainError,
    PromotionCheckDecision,
    PromotionCheckRequest,
    StorageStatus,
    TranscriptionResult,
    VideoFormat,
)

DEFAULT_MAX_PDF_BYTES = 25 * 1024 * 1024
DEFAULT_MAX_IMAGE_BYTES = 10 * 1024 * 1024
DEFAULT_MAX_IMAGE_WIDTH = 16384
DEFAULT_MAX_IMAGE_HEIGHT = 16384
DEFAULT_MAX_IMAGE_PIXELS = 64_000_000
DEFAULT_MAX_IMAGE_PAGES = 16
DEFAULT_IMAGE_TIMEOUT_SECONDS = 5.0
DEFAULT_MAX_AUDIO_BYTES = 10 * 1024 * 1024
DEFAULT_MAX_AUDIO_DURATION_SECONDS = 3600.0
DEFAULT_AUDIO_TIMEOUT_SECONDS = 5.0
DEFAULT_MAX_VIDEO_BYTES = 10 * 1024 * 1024
DEFAULT_MAX_VIDEO_WIDTH = 7680
DEFAULT_MAX_VIDEO_HEIGHT = 4320
DEFAULT_MAX_VIDEO_PIXELS = 33_177_600
DEFAULT_MAX_VIDEO_DURATION_SECONDS = 3600.0
DEFAULT_MAX_VIDEO_STREAMS = 16
DEFAULT_VIDEO_TIMEOUT_SECONDS = 5.0
MAX_EXIF_STRING_LENGTH = 256
MAX_EXIF_ENTRIES = 32

_PDF_MAGIC = b"%PDF-"
_JPEG_MAGIC = b"\xff\xd8\xff"
_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_TIFF_LE_MAGIC = b"II*\x00"
_TIFF_BE_MAGIC = b"MM\x00*"
_OGG_MAGIC = b"OggS"
_FLAC_MAGIC = b"fLaC"
_EBML_MAGIC = b"\x1a\x45\xdf\xa3"
_MP4_AUDIO_ONLY_BRANDS = frozenset({b"M4A ", b"M4B ", b"M4P "})
_MP4_GENERIC_BRANDS = frozenset({b"mp41", b"mp42", b"isom", b"iso2", b"dash"})
_MP4_VIDEO_ONLY_BRANDS = frozenset({b"avc1", b"M4V ", b"iso4", b"iso5", b"iso6", b"MSNV"})
_MOV_BRANDS = frozenset({b"qt  "})
_HEX_CHARS = frozenset("0123456789abcdef")

IMAGE_MIME_TYPES: dict[ImageFormat, str] = {
    ImageFormat.JPEG: "image/jpeg",
    ImageFormat.PNG: "image/png",
    ImageFormat.WEBP: "image/webp",
    ImageFormat.TIFF: "image/tiff",
}

AUDIO_MIME_TYPES: dict[AudioFormat, str] = {
    AudioFormat.WAV: "audio/wav",
    AudioFormat.MP3: "audio/mpeg",
    AudioFormat.OGG: "audio/ogg",
    AudioFormat.FLAC: "audio/flac",
    AudioFormat.M4A: "audio/mp4",
}

VIDEO_MIME_TYPES: dict[VideoFormat, str] = {
    VideoFormat.MP4: "video/mp4",
    VideoFormat.WEBM: "video/webm",
    VideoFormat.MKV: "video/x-matroska",
    VideoFormat.MOV: "video/quicktime",
}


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


def detect_image_format_by_magic(data: bytes) -> ImageFormat | None:
    """Identify supported image format strictly from binary magic bytes."""
    if not isinstance(data, (bytes, bytearray)):
        return None
    raw = bytes(data)
    if raw.startswith(_JPEG_MAGIC):
        return ImageFormat.JPEG
    if raw.startswith(_PNG_MAGIC):
        return ImageFormat.PNG
    if len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return ImageFormat.WEBP
    if raw.startswith(_TIFF_LE_MAGIC) or raw.startswith(_TIFF_BE_MAGIC):
        return ImageFormat.TIFF
    return None


def _is_mp3_magic(raw: bytes) -> bool:
    if len(raw) >= 10 and raw[:3] == b"ID3":
        if all(b < 0x80 for b in raw[6:10]):
            return True
    if len(raw) >= 4 and raw[0] == 0xFF and (raw[1] & 0xE0) == 0xE0:
        version_bits = (raw[1] >> 3) & 0x03
        layer_bits = (raw[1] >> 1) & 0x03
        bitrate_idx = (raw[2] >> 4) & 0x0F
        sample_idx = (raw[2] >> 2) & 0x03
        if version_bits != 1 and layer_bits != 0 and bitrate_idx not in (0, 15) and sample_idx != 3:
            return True
    return False


def _has_mp4_handler(raw: bytes, target: bytes) -> bool:
    needle = b"hdlr\x00\x00\x00\x00"
    limit = min(len(raw), 512 * 1024)
    idx = raw.find(needle, 0, limit)
    checks = 0
    while idx >= 0 and checks < 32:
        checks += 1
        if idx + 16 <= len(raw) and raw[idx + 12 : idx + 16] == target:
            return True
        idx = raw.find(needle, idx + 4, limit)
    return False


def _ftyp_brands(raw: bytes) -> tuple[bytes, set[bytes]] | None:
    if len(raw) < 12 or raw[4:8] != b"ftyp":
        return None
    major = raw[8:12]
    compat: set[bytes] = set()
    box_size = int.from_bytes(raw[0:4], "big")
    if 16 <= box_size <= min(len(raw), 128):
        for off in range(16, box_size - 3, 4):
            compat.add(raw[off : off + 4])
    return major, compat


def _is_m4a_magic(raw: bytes) -> bool:
    parsed = _ftyp_brands(raw)
    if parsed is None:
        return False
    major, compat = parsed
    if major in _MP4_AUDIO_ONLY_BRANDS or bool(compat & _MP4_AUDIO_ONLY_BRANDS):
        return True
    if major in _MP4_GENERIC_BRANDS:
        return _has_mp4_handler(raw, b"soun") and not _has_mp4_handler(raw, b"vide")
    return False


def _detect_ebml_video_format(raw: bytes) -> VideoFormat | None:
    if len(raw) < 12 or not raw.startswith(_EBML_MAGIC):
        return None
    header = raw[: min(len(raw), 128)].lower()
    if b"webm" in header:
        return VideoFormat.WEBM
    if b"matroska" in header:
        return VideoFormat.MKV
    return None


def detect_video_format_by_magic(data: bytes) -> VideoFormat | None:
    """Identify supported video format (MP4, WEBM, MKV, MOV) strictly from binary headers."""
    if not isinstance(data, (bytes, bytearray)):
        return None
    raw = bytes(data)
    ebml_fmt = _detect_ebml_video_format(raw)
    if ebml_fmt is not None:
        return ebml_fmt
    parsed = _ftyp_brands(raw)
    if parsed is None:
        return None
    major, compat = parsed
    if major in _MP4_AUDIO_ONLY_BRANDS or bool(compat & _MP4_AUDIO_ONLY_BRANDS):
        return None
    if major in _MOV_BRANDS or bool(compat & _MOV_BRANDS):
        return VideoFormat.MOV
    if major in _MP4_VIDEO_ONLY_BRANDS or bool(compat & _MP4_VIDEO_ONLY_BRANDS):
        return VideoFormat.MP4
    if major in _MP4_GENERIC_BRANDS or bool(compat & _MP4_GENERIC_BRANDS):
        if _has_mp4_handler(raw, b"vide") or not _has_mp4_handler(raw, b"soun"):
            return VideoFormat.MP4
    return None


def detect_audio_format_by_magic(data: bytes) -> AudioFormat | None:
    """Identify supported audio format strictly from binary magic bytes."""
    if not isinstance(data, (bytes, bytearray)):
        return None
    raw = bytes(data)
    if len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WAVE":
        return AudioFormat.WAV
    if raw.startswith(_FLAC_MAGIC):
        return AudioFormat.FLAC
    if raw.startswith(_OGG_MAGIC):
        return AudioFormat.OGG
    if _is_m4a_magic(raw):
        return AudioFormat.M4A
    if _is_mp3_magic(raw):
        return AudioFormat.MP3
    return None


def detect_media_kind_by_magic(data: bytes) -> str | None:
    """Classify bytes as PDF, IMAGE, VIDEO, or audio strictly from magic headers (never extension/MIME)."""
    if not isinstance(data, (bytes, bytearray)):
        return None
    raw = bytes(data)
    if raw.startswith(_PDF_MAGIC):
        return "PDF"
    if detect_image_format_by_magic(raw) is not None:
        return "IMAGE"
    if detect_video_format_by_magic(raw) is not None:
        return "VIDEO"
    if detect_audio_format_by_magic(raw) is not None:
        return "audio"
    return None


def validate_audio_magic(data: bytes, *, max_bytes: int = DEFAULT_MAX_AUDIO_BYTES) -> AudioFormat:
    """Validate raw audio payload strictly by magic bytes and byte size limit."""
    if not isinstance(data, (bytes, bytearray)):
        raise InvalidAudioError("Conteúdo de áudio inválido (tipo de dados não suportado).")
    if len(data) == 0:
        raise InvalidAudioError("Ficheiro de áudio vazio.", code="EMPTY_AUDIO")
    if len(data) > max_bytes:
        raise InvalidAudioError(
            f"Ficheiro de áudio excede o limite máximo permitido ({max_bytes} bytes).",
            code="AUDIO_TOO_LARGE",
        )
    fmt = detect_audio_format_by_magic(data)
    if fmt is None:
        raise InvalidAudioError(
            "Assinatura binária inválida: esperado WAV, MP3, OGG, FLAC ou M4A/MP4 áudio.",
            code="INVALID_AUDIO_MAGIC",
        )
    return fmt


def validate_audio_duration(
    duration_seconds: float | None,
    *,
    max_duration_seconds: float = DEFAULT_MAX_AUDIO_DURATION_SECONDS,
) -> None:
    """Reject audio assets whose verified duration exceeds the configured ceiling."""
    if duration_seconds is None:
        return
    if duration_seconds != duration_seconds or duration_seconds < 0:
        raise InvalidAudioError("Duração de áudio inválida.", code="MALFORMED_AUDIO")
    if duration_seconds > max_duration_seconds:
        raise InvalidAudioError(
            f"Duração do áudio ({duration_seconds:.2f}s) excede o limite máximo de {max_duration_seconds:.0f}s.",
            code="AUDIO_TOO_LONG",
        )


def validate_video_magic(data: bytes, *, max_bytes: int = DEFAULT_MAX_VIDEO_BYTES) -> VideoFormat:
    """Validate raw video payload strictly by magic bytes and byte size limit."""
    if not isinstance(data, (bytes, bytearray)):
        raise InvalidVideoError("Conteúdo de vídeo inválido (tipo de dados não suportado).")
    if len(data) == 0:
        raise InvalidVideoError("Ficheiro de vídeo vazio.", code="EMPTY_VIDEO")
    if len(data) > max_bytes:
        raise InvalidVideoError(
            f"Ficheiro de vídeo excede o limite máximo permitido ({max_bytes} bytes).",
            code="VIDEO_TOO_LARGE",
        )
    fmt = detect_video_format_by_magic(data)
    if fmt is None:
        raise InvalidVideoError(
            "Assinatura binária inválida: esperado MP4, WEBM, MKV ou MOV.",
            code="INVALID_VIDEO_MAGIC",
        )
    return fmt


def validate_video_dimensions(
    *,
    width: int | None,
    height: int | None,
    max_width: int = DEFAULT_MAX_VIDEO_WIDTH,
    max_height: int = DEFAULT_MAX_VIDEO_HEIGHT,
    max_total_pixels: int = DEFAULT_MAX_VIDEO_PIXELS,
) -> None:
    """Enforce bounded video frame resolution against decompression/decoder bombs."""
    if width is None and height is None:
        return
    if (width is not None and width <= 0) or (height is not None and height <= 0):
        raise InvalidVideoError("Dimensões de vídeo inválidas.", code="MALFORMED_VIDEO")
    if width is not None and width > max_width:
        raise InvalidVideoError(
            f"Largura do vídeo ({width}px) excede o limite máximo de {max_width}px.",
            code="VIDEO_BOMB_DETECTED",
        )
    if height is not None and height > max_height:
        raise InvalidVideoError(
            f"Altura do vídeo ({height}px) excede o limite máximo de {max_height}px.",
            code="VIDEO_BOMB_DETECTED",
        )
    if width is not None and height is not None and (width * height) > max_total_pixels:
        raise InvalidVideoError(
            f"Resolução do vídeo ({width}x{height}) excede o limite máximo de {max_total_pixels} px.",
            code="VIDEO_BOMB_DETECTED",
        )


def validate_video_duration(
    duration_seconds: float | None,
    *,
    max_duration_seconds: float = DEFAULT_MAX_VIDEO_DURATION_SECONDS,
) -> None:
    """Reject video assets whose verified duration exceeds the configured ceiling."""
    if duration_seconds is None:
        return
    if duration_seconds != duration_seconds or duration_seconds < 0:
        raise InvalidVideoError("Duração de vídeo inválida.", code="MALFORMED_VIDEO")
    if duration_seconds > max_duration_seconds:
        raise InvalidVideoError(
            f"Duração do vídeo ({duration_seconds:.2f}s) excede o limite máximo de {max_duration_seconds:.0f}s.",
            code="VIDEO_TOO_LONG",
        )


def validate_video_stream_count(
    stream_count: int | None,
    *,
    max_streams: int = DEFAULT_MAX_VIDEO_STREAMS,
) -> None:
    """Reject container payloads declaring an excessive number of streams/tracks."""
    if stream_count is None:
        return
    if stream_count < 0:
        raise InvalidVideoError("Contagem de streams de vídeo inválida.", code="MALFORMED_VIDEO")
    if stream_count > max_streams:
        raise InvalidVideoError(
            f"Contagem de streams ({stream_count}) excede o limite máximo de {max_streams}.",
            code="VIDEO_TOO_MANY_STREAMS",
        )


def validate_image_magic(data: bytes, *, max_bytes: int = DEFAULT_MAX_IMAGE_BYTES) -> ImageFormat:
    """Validate raw image payload strictly by magic bytes and byte size limit."""
    if not isinstance(data, (bytes, bytearray)):
        raise InvalidImageError("Conteúdo de imagem inválido (tipo de dados não suportado).")
    if len(data) == 0:
        raise InvalidImageError("Ficheiro de imagem vazio.", code="EMPTY_IMAGE")
    if len(data) > max_bytes:
        raise InvalidImageError(
            f"Ficheiro de imagem excede o limite máximo permitido ({max_bytes} bytes).",
            code="IMAGE_TOO_LARGE",
        )
    fmt = detect_image_format_by_magic(data)
    if fmt is None:
        raise InvalidImageError(
            "Assinatura binária inválida: esperado JPEG, PNG, WEBP ou TIFF.",
            code="INVALID_IMAGE_MAGIC",
        )
    return fmt


def validate_image_dimensions(
    *,
    width: int,
    height: int,
    page_count: int = 1,
    max_width: int = DEFAULT_MAX_IMAGE_WIDTH,
    max_height: int = DEFAULT_MAX_IMAGE_HEIGHT,
    max_total_pixels: int = DEFAULT_MAX_IMAGE_PIXELS,
    max_pages: int = DEFAULT_MAX_IMAGE_PAGES,
) -> None:
    """Enforce bounded pixel dimensions and page count against decompression bombs."""
    if width <= 0 or height <= 0:
        raise InvalidImageError("Dimensões de imagem inválidas.", code="MALFORMED_IMAGE")
    if page_count <= 0:
        raise InvalidImageError("Contagem de páginas inválida.", code="MALFORMED_IMAGE")
    if page_count > max_pages:
        raise InvalidImageError(
            f"Imagem multipágina excede o limite máximo de {max_pages} páginas.",
            code="IMAGE_TOO_MANY_PAGES",
        )
    if width > max_width or height > max_height or (width * height) > max_total_pixels:
        raise InvalidImageError(
            (
                f"Dimensões da imagem ({width}x{height}) excedem os limites de segurança "
                f"({max_width}x{max_height}, max {max_total_pixels} px)."
            ),
            code="IMAGE_BOMB_DETECTED",
        )


def sanitize_exif_value(value: object) -> str | int | float | bool | None:
    """Sanitize EXIF metadata strictly to safe primitive values without executable content."""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value if -10**18 <= value <= 10**18 else None
    if isinstance(value, float):
        # Reject NaN / Inf without importing math (NaN != NaN).
        if value != value or value in (float("inf"), float("-inf")):
            return None
        return round(value, 6)
    if isinstance(value, str):
        cleaned = "".join(ch for ch in value if ch >= " " and ch != "\x7f").strip()
        if not cleaned:
            return None
        lowered = cleaned.lower()
        if "<script" in lowered or "javascript:" in lowered or "onerror=" in lowered or "onload=" in lowered:
            cleaned = cleaned.replace("<", "").replace(">", "")
        return cleaned[:MAX_EXIF_STRING_LENGTH]
    return None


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


def _normalize_actor_id(value: str | None) -> str:
    return value.strip().lower() if isinstance(value, str) else ""


def evaluate_promotion_eligibility(req: PromotionCheckRequest) -> PromotionCheckDecision:
    """Fail-closed pure policy check aligned with TS `evaluatePromotionReadiness`.

    Evaluates gates in deterministic precedence order:
    `clearance_match` -> `integrity_verified` -> `storage_persisted` -> `four_eyes_attestation`.

    Client-supplied `req.human_validated` is explicitly ignored; only verifiable
    server-side attestation (`req.validator_actor`) counts, and self-approval
    against `asset.created_by` or `req.actor_id` is rejected.

    Stage 1 does NOT implement effective promotion; even when every precondition
    is satisfied, this function explicitly refuses execution with
    `PROMOTION_NOT_ENABLED_IN_STAGE_1`.
    """
    _ = req.human_validated

    if not req.actor_authorized:
        clearance_gate: dict[str, object] = {
            "id": "clearance_match",
            "label": "Autorização & credenciação",
            "ok": False,
            "code": "PROMOTION_UNAUTHORIZED",
            "detail": "Actor não autorizado para promover activos de mídia.",
        }
    elif (
        not isinstance(req.required_classification_rank, int)
        or isinstance(req.required_classification_rank, bool)
        or not (1 <= req.required_classification_rank <= 4)
    ):
        clearance_gate = {
            "id": "clearance_match",
            "label": "Autorização & credenciação",
            "ok": False,
            "code": "INVALID_PROMOTION_PAYLOAD",
            "detail": "requestedClassificationRank deve ser um inteiro entre 1 e 4.",
        }
    elif req.required_classification_rank < req.asset.classification_rank:
        clearance_gate = {
            "id": "clearance_match",
            "label": "Autorização & credenciação",
            "ok": False,
            "code": "PROMOTION_CLASSIFICATION_DOWNGRADE_FORBIDDEN",
            "detail": "Promoção bloqueada: rebaixamento de classificação não permitido.",
        }
    elif req.actor_max_rank < req.required_classification_rank:
        clearance_gate = {
            "id": "clearance_match",
            "label": "Autorização & credenciação",
            "ok": False,
            "code": "PROMOTION_CLEARANCE_INSUFFICIENT",
            "detail": "Credenciação insuficiente para promover este activo classificado.",
        }
    else:
        clearance_gate = {
            "id": "clearance_match",
            "label": "Autorização & credenciação",
            "ok": True,
            "code": None,
            "detail": "Credenciação compatível com a classificação do activo.",
        }

    sha_ok = (
        isinstance(req.asset.sha256, str)
        and is_valid_sha256_hex(req.asset.sha256.lower())
        and isinstance(req.asset.byte_size, int)
        and not isinstance(req.asset.byte_size, bool)
        and req.asset.byte_size > 0
    )
    integrity_gate: dict[str, object] = (
        {
            "id": "integrity_verified",
            "label": "Integridade SHA-256",
            "ok": True,
            "code": None,
            "detail": "Resumo SHA-256 e dimensão do activo válidos.",
        }
        if sha_ok
        else {
            "id": "integrity_verified",
            "label": "Integridade SHA-256",
            "ok": False,
            "code": "PROMOTION_INTEGRITY_FAILED",
            "detail": "Integridade SHA-256 ou tamanho do activo não verificado.",
        }
    )

    storage_gate: dict[str, object] = (
        {
            "id": "storage_persisted",
            "label": "Armazenamento persistente",
            "ok": True,
            "code": None,
            "detail": "Armazenamento persistente confirmado.",
        }
        if req.asset.storage_status == StorageStatus.PERSISTED
        else {
            "id": "storage_persisted",
            "label": "Armazenamento persistente",
            "ok": False,
            "code": "PROMOTION_REQUIRES_PERSISTED_STORAGE",
            "detail": "Promoção bloqueada: requer armazenamento persistente confirmado (read-back).",
        }
    )

    attestor_norm = _normalize_actor_id(req.validator_actor)
    owner_norm = _normalize_actor_id(req.asset.created_by)
    actor_norm = _normalize_actor_id(req.actor_id)
    if not attestor_norm:
        four_eyes_gate: dict[str, object] = {
            "id": "four_eyes_attestation",
            "label": "Atestação humana independente (4 olhos)",
            "ok": False,
            "code": "PROMOTION_REQUIRES_HUMAN_VALIDATION",
            "detail": "Promoção requer atestação humana registada no servidor.",
        }
    elif attestor_norm == owner_norm or (actor_norm and attestor_norm == actor_norm):
        four_eyes_gate = {
            "id": "four_eyes_attestation",
            "label": "Atestação humana independente (4 olhos)",
            "ok": False,
            "code": "PROMOTION_SELF_APPROVAL_FORBIDDEN",
            "detail": (
                "Auto-aprovação bloqueada: o atestador deve ser distinto do "
                "remetente e do requerente."
            ),
        }
    else:
        four_eyes_gate = {
            "id": "four_eyes_attestation",
            "label": "Atestação humana independente (4 olhos)",
            "ok": True,
            "code": None,
            "detail": "Atestação humana independente verificada no servidor.",
        }

    gates = (clearance_gate, integrity_gate, storage_gate, four_eyes_gate)
    first_failed = next((gate for gate in gates if not gate["ok"]), None)
    if first_failed is not None:
        return PromotionCheckDecision(
            allowed=False,
            reason_code=str(first_failed["code"]),
            detail=str(first_failed["detail"]),
            gates=gates,
        )

    return PromotionCheckDecision(
        allowed=False,
        reason_code="PROMOTION_NOT_ENABLED_IN_STAGE_1",
        detail="Promoção efectiva não implementada na Etapa 1 (apenas fundação vertical PDF).",
        gates=gates,
    )

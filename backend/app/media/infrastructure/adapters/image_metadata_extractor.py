"""Bounded forensic image metadata extractor (JPEG, PNG, WEBP, multi-page TIFF).

Zero third-party dependencies, zero shell calls, zero full-pixel decompression.
Validates binary magic headers, enforces dimension/pixel/page/timeout bounds,
and sanitizes EXIF metadata strictly to safe primitive values.
"""

from __future__ import annotations

import hashlib
import struct
import time
import zlib
from typing import Any

from ...domain.contracts import ImageFormat, ImageMetadata, InvalidImageError
from ...domain.policies import (
    DEFAULT_IMAGE_TIMEOUT_SECONDS,
    DEFAULT_MAX_IMAGE_BYTES,
    DEFAULT_MAX_IMAGE_HEIGHT,
    DEFAULT_MAX_IMAGE_PAGES,
    DEFAULT_MAX_IMAGE_PIXELS,
    DEFAULT_MAX_IMAGE_WIDTH,
    IMAGE_MIME_TYPES,
    MAX_EXIF_ENTRIES,
    sanitize_exif_value,
    validate_image_dimensions,
    validate_image_magic,
)

# Allowlisted safe forensic EXIF/TIFF tag IDs (IFD0 & ExifIFD).
_SAFE_IFD_TAGS: dict[int, str] = {
    270: "ImageDescription",
    271: "Make",
    272: "Model",
    274: "Orientation",
    282: "XResolution",
    283: "YResolution",
    296: "ResolutionUnit",
    305: "Software",
    306: "DateTime",
    315: "Artist",
    33432: "Copyright",
    33434: "ExposureTime",
    33437: "FNumber",
    34855: "ISOSpeedRatings",
    36867: "DateTimeOriginal",
    36868: "DateTimeDigitized",
    37386: "FocalLength",
    40961: "ColorSpace",
}

_TIFF_TYPE_SIZES: dict[int, int] = {
    1: 1,   # BYTE
    2: 1,   # ASCII
    3: 2,   # SHORT
    4: 4,   # LONG
    5: 8,   # RATIONAL
    7: 1,   # UNDEFINED (ignored for safety)
    9: 4,   # SLONG
    10: 8,  # SRATIONAL
}

_JPEG_SOF_MARKERS = frozenset({
    0xC0, 0xC1, 0xC2, 0xC3,
    0xC5, 0xC6, 0xC7,
    0xC9, 0xCA, 0xCB,
    0xCD, 0xCE, 0xCF,
})

_MAX_SCAN_SEGMENTS = 2048
_MAX_IFD_ENTRIES = 256


def apply_resource_limits(*, cpu_seconds: int = 5, max_fsize_bytes: int = 16 * 1024 * 1024) -> bool:
    """Apply POSIX RLIMIT_CPU and RLIMIT_FSIZE bounds for isolated worker subprocesses."""
    try:
        import resource

        cpu_lim = max(1, int(cpu_seconds))
        resource.setrlimit(resource.RLIMIT_CPU, (cpu_lim, cpu_lim))
        fsize_lim = max(1024, int(max_fsize_bytes))
        resource.setrlimit(resource.RLIMIT_FSIZE, (fsize_lim, fsize_lim))
        return True
    except (ImportError, OSError, ValueError):
        return False


def _check_deadline(deadline: float) -> None:
    if time.monotonic() > deadline:
        raise InvalidImageError(
            "Tempo limite excedido durante a inspecção do cabeçalho da imagem.",
            code="IMAGE_INSPECTION_TIMEOUT",
        )


def _read_tiff_values(
    tiff: bytes,
    endian: str,
    field_type: int,
    count: int,
    raw_value_field: bytes,
) -> list[Any] | None:
    elem_size = _TIFF_TYPE_SIZES.get(field_type)
    if elem_size is None or count <= 0 or count > 1024:
        return None
    total_size = elem_size * count
    if total_size <= 4:
        data = raw_value_field[:total_size]
    else:
        offset = struct.unpack(f"{endian}I", raw_value_field)[0]
        if offset + total_size > len(tiff) or offset < 8:
            return None
        data = tiff[offset : offset + total_size]

    if field_type == 2:  # ASCII
        text = data.split(b"\x00", 1)[0].decode("latin-1", errors="ignore")
        return [text]
    if field_type == 1:  # BYTE
        return list(data)
    if field_type == 3:  # SHORT
        return list(struct.unpack(f"{endian}{count}H", data))
    if field_type == 4:  # LONG
        return list(struct.unpack(f"{endian}{count}I", data))
    if field_type == 9:  # SLONG
        return list(struct.unpack(f"{endian}{count}i", data))
    if field_type == 5:  # RATIONAL
        out: list[float] = []
        for i in range(count):
            num, den = struct.unpack(f"{endian}II", data[i * 8 : i * 8 + 8])
            if den != 0:
                out.append(num / den)
        return out or None
    if field_type == 10:  # SRATIONAL
        out_s: list[float] = []
        for i in range(count):
            num, den = struct.unpack(f"{endian}ii", data[i * 8 : i * 8 + 8])
            if den != 0:
                out_s.append(num / den)
        return out_s or None
    return None


def _parse_ifd_entries(
    tiff: bytes,
    endian: str,
    offset: int,
) -> tuple[dict[int, tuple[int, int, bytes]], int]:
    if offset < 8 or offset + 2 > len(tiff):
        raise InvalidImageError("Offset IFD inválido ou truncado.", code="MALFORMED_IMAGE")
    entry_count = struct.unpack(f"{endian}H", tiff[offset : offset + 2])[0]
    if entry_count > _MAX_IFD_ENTRIES:
        raise InvalidImageError("Tabela IFD excede o limite de entradas permitido.", code="MALFORMED_IMAGE")
    entries_end = offset + 2 + entry_count * 12
    if entries_end + 4 > len(tiff):
        raise InvalidImageError("Entradas IFD truncadas.", code="MALFORMED_IMAGE")

    entries: dict[int, tuple[int, int, bytes]] = {}
    pos = offset + 2
    for _ in range(entry_count):
        tag, field_type, count = struct.unpack(f"{endian}HHI", tiff[pos : pos + 8])
        raw_val = tiff[pos + 8 : pos + 12]
        entries[tag] = (field_type, count, raw_val)
        pos += 12
    next_ifd = struct.unpack(f"{endian}I", tiff[pos : pos + 4])[0]
    return entries, next_ifd


def _extract_safe_exif_from_tiff(
    tiff: bytes,
    *,
    deadline: float,
    strict_header: bool = False,
) -> tuple[dict[str, str | int | float | bool | None], dict[int, tuple[int, int, bytes]], str, int]:
    """Parse a TIFF byte slice safely returning (sanitized_exif, ifd0_entries, endian, first_ifd_next)."""
    if len(tiff) < 8:
        if strict_header:
            raise InvalidImageError("Cabeçalho TIFF truncado.", code="MALFORMED_IMAGE")
        return {}, {}, "<", 0
    order = tiff[:2]
    if order == b"II":
        endian = "<"
    elif order == b"MM":
        endian = ">"
    else:
        if strict_header:
            raise InvalidImageError("Ordem de bytes TIFF inválida.", code="MALFORMED_IMAGE")
        return {}, {}, "<", 0
    magic = struct.unpack(f"{endian}H", tiff[2:4])[0]
    if magic != 42:
        if strict_header:
            raise InvalidImageError("Assinatura TIFF inválida.", code="MALFORMED_IMAGE")
        return {}, {}, endian, 0
    first_ifd = struct.unpack(f"{endian}I", tiff[4:8])[0]
    if first_ifd == 0 or first_ifd >= len(tiff):
        if strict_header:
            raise InvalidImageError("IFD principal TIFF ausente.", code="MALFORMED_IMAGE")
        return {}, {}, endian, 0

    try:
        ifd0, next_ifd = _parse_ifd_entries(tiff, endian, first_ifd)
    except InvalidImageError:
        if strict_header:
            raise
        return {}, {}, endian, 0

    exif: dict[str, str | int | float | bool | None] = {}

    def _collect_from(entries: dict[int, tuple[int, int, bytes]]) -> None:
        for tag, name in _SAFE_IFD_TAGS.items():
            if len(exif) >= MAX_EXIF_ENTRIES:
                return
            spec = entries.get(tag)
            if spec is None:
                continue
            vals = _read_tiff_values(tiff, endian, spec[0], spec[1], spec[2])
            if not vals:
                continue
            sanitized = sanitize_exif_value(vals[0])
            if sanitized is not None:
                exif[name] = sanitized

    _check_deadline(deadline)
    _collect_from(ifd0)

    exif_ptr = ifd0.get(34665)  # ExifIFD
    if exif_ptr is not None and len(exif) < MAX_EXIF_ENTRIES:
        vals = _read_tiff_values(tiff, endian, exif_ptr[0], exif_ptr[1], exif_ptr[2])
        if vals and isinstance(vals[0], int) and 8 <= vals[0] < len(tiff):
            try:
                sub_ifd, _ = _parse_ifd_entries(tiff, endian, vals[0])
                _collect_from(sub_ifd)
            except InvalidImageError:
                pass

    return exif, ifd0, endian, next_ifd


def _color_mode_from_tiff(
    tiff: bytes,
    endian: str,
    entries: dict[int, tuple[int, int, bytes]],
) -> str | None:
    def _first_int(tag: int) -> int | None:
        spec = entries.get(tag)
        if spec is None:
            return None
        vals = _read_tiff_values(tiff, endian, spec[0], spec[1], spec[2])
        if vals and isinstance(vals[0], int):
            return vals[0]
        return None

    photometric = _first_int(262)
    samples = _first_int(277) or 1
    if photometric in (0, 1):
        return "LA" if samples == 2 else "L"
    if photometric == 2:
        return "RGBA" if samples >= 4 else "RGB"
    if photometric == 3:
        return "P"
    if photometric == 5:
        return "CMYK"
    if photometric == 6:
        return "YCbCr"
    return None


def _read_ifd_dim(tiff: bytes, endian: str, entries: dict[int, tuple[int, int, bytes]], tag: int) -> int:
    spec = entries.get(tag)
    if spec is None:
        raise InvalidImageError("Dimensões obrigatórias ausentes no TIFF.", code="MALFORMED_IMAGE")
    vals = _read_tiff_values(tiff, endian, spec[0], spec[1], spec[2])
    if not vals or not isinstance(vals[0], int) or vals[0] <= 0:
        raise InvalidImageError("Dimensão TIFF inválida.", code="MALFORMED_IMAGE")
    return vals[0]


class BoundedImageMetadataExtractor:
    """Safe bounded forensic inspector for JPEG, PNG, WEBP, and multi-page TIFF."""

    extractor_name = "sinse-image-header"
    extractor_version = "1.0"

    def __init__(
        self,
        *,
        max_input_bytes: int = DEFAULT_MAX_IMAGE_BYTES,
        max_width: int = DEFAULT_MAX_IMAGE_WIDTH,
        max_height: int = DEFAULT_MAX_IMAGE_HEIGHT,
        max_total_pixels: int = DEFAULT_MAX_IMAGE_PIXELS,
        max_pages: int = DEFAULT_MAX_IMAGE_PAGES,
        timeout_seconds: float = DEFAULT_IMAGE_TIMEOUT_SECONDS,
    ) -> None:
        self._max_input_bytes = max_input_bytes
        self._max_width = max_width
        self._max_height = max_height
        self._max_total_pixels = max_total_pixels
        self._max_pages = max_pages
        self._timeout_seconds = max(0.05, float(timeout_seconds))

    def inspect_image(
        self,
        *,
        asset_id: str,
        image_bytes: bytes,
        expected_sha256: str,
    ) -> ImageMetadata:
        _ = asset_id
        fmt = validate_image_magic(image_bytes, max_bytes=self._max_input_bytes)
        actual_sha = hashlib.sha256(image_bytes).hexdigest()
        if expected_sha256 and actual_sha != expected_sha256:
            raise InvalidImageError(
                "Integridade SHA-256 inválida durante inspecção da imagem.",
                code="SHA256_MISMATCH",
            )
        deadline = time.monotonic() + self._timeout_seconds
        if fmt == ImageFormat.JPEG:
            return self._inspect_jpeg(image_bytes, deadline)
        if fmt == ImageFormat.PNG:
            return self._inspect_png(image_bytes, deadline)
        if fmt == ImageFormat.WEBP:
            return self._inspect_webp(image_bytes, deadline)
        return self._inspect_tiff(image_bytes, deadline)

    def _inspect_jpeg(self, data: bytes, deadline: float) -> ImageMetadata:
        n = len(data)
        pos = 2
        width = 0
        height = 0
        color_mode: str | None = None
        exif: dict[str, str | int | float | bool | None] = {}
        segments = 0

        while pos < n and segments < _MAX_SCAN_SEGMENTS:
            _check_deadline(deadline)
            segments += 1
            if data[pos] != 0xFF:
                raise InvalidImageError("Estrutura de segmentos JPEG inválida.", code="MALFORMED_IMAGE")
            while pos < n and data[pos] == 0xFF:
                pos += 1
            if pos >= n:
                break
            marker = data[pos]
            pos += 1
            if marker in (0xD8, 0xD9) or (0xD0 <= marker <= 0xD7) or marker == 0x01:
                if marker == 0xD9:
                    break
                continue
            if marker == 0xDA:  # Start of Scan — header complete
                break
            if pos + 2 > n:
                raise InvalidImageError("Segmento JPEG truncado.", code="MALFORMED_IMAGE")
            seg_len = struct.unpack(">H", data[pos : pos + 2])[0]
            if seg_len < 2 or pos + seg_len > n:
                raise InvalidImageError("Comprimento de segmento JPEG inválido.", code="MALFORMED_IMAGE")
            seg_data = data[pos + 2 : pos + seg_len]
            if marker in _JPEG_SOF_MARKERS:
                if len(seg_data) < 6:
                    raise InvalidImageError("Cabeçalho SOF JPEG truncado.", code="MALFORMED_IMAGE")
                height, width, components = struct.unpack(">HHB", seg_data[1:6])
                color_mode = {1: "L", 3: "RGB", 4: "CMYK"}.get(components, f"CH-{components}")
            elif marker == 0xE1 and seg_data.startswith(b"Exif\x00\x00") and not exif:
                exif, _ifd0, _endian, _next = _extract_safe_exif_from_tiff(
                    seg_data[6:], deadline=deadline, strict_header=False
                )
            pos += seg_len

        if width <= 0 or height <= 0:
            raise InvalidImageError("Cabeçalho de dimensões JPEG ausente ou inválido.", code="MALFORMED_IMAGE")
        validate_image_dimensions(
            width=width,
            height=height,
            page_count=1,
            max_width=self._max_width,
            max_height=self._max_height,
            max_total_pixels=self._max_total_pixels,
            max_pages=self._max_pages,
        )
        return ImageMetadata(
            format=ImageFormat.JPEG,
            mime_type=IMAGE_MIME_TYPES[ImageFormat.JPEG],
            width=width,
            height=height,
            color_mode=color_mode,
            page_count=1,
            exif=exif,
        )

    def _inspect_png(self, data: bytes, deadline: float) -> ImageMetadata:
        n = len(data)
        if n < 33:
            raise InvalidImageError("Cabeçalho PNG truncado.", code="MALFORMED_IMAGE")
        ihdr_len = struct.unpack(">I", data[8:12])[0]
        if data[12:16] != b"IHDR" or ihdr_len != 13:
            raise InvalidImageError("Chunk IHDR PNG ausente ou inválido.", code="MALFORMED_IMAGE")
        width, height, _bit_depth, color_type = struct.unpack(">IIBB", data[16:26])
        color_mode = {0: "L", 2: "RGB", 3: "P", 4: "LA", 6: "RGBA"}.get(color_type)
        exif: dict[str, str | int | float | bool | None] = {}

        # Scan bounded chunks for optional eXIf metadata, CRC-32 integrity, and mandatory IEND.
        pos = 8
        chunks = 0
        seen_iend = False
        while pos + 8 <= n and chunks < _MAX_SCAN_SEGMENTS:
            _check_deadline(deadline)
            chunks += 1
            chunk_len = struct.unpack(">I", data[pos : pos + 4])[0]
            chunk_type = data[pos + 4 : pos + 8]
            chunk_end = pos + 12 + chunk_len
            if chunk_end > n:
                raise InvalidImageError("Chunk PNG truncado.", code="MALFORMED_IMAGE")
            chunk_data = data[pos + 8 : pos + 8 + chunk_len]
            stored_crc = struct.unpack(">I", data[pos + 8 + chunk_len : chunk_end])[0]
            actual_crc = zlib.crc32(chunk_type + chunk_data) & 0xFFFFFFFF
            if actual_crc != stored_crc:
                raise InvalidImageError("Checksum CRC-32 de chunk PNG inválido.", code="MALFORMED_IMAGE")
            if chunk_type == b"eXIf" and not exif:
                exif, _ifd0, _endian, _next = _extract_safe_exif_from_tiff(
                    chunk_data, deadline=deadline, strict_header=False
                )
            if chunk_type == b"IEND":
                if chunk_len != 0:
                    raise InvalidImageError("Chunk IEND PNG inválido.", code="MALFORMED_IMAGE")
                seen_iend = True
                break
            pos = chunk_end

        if not seen_iend:
            raise InvalidImageError("Terminador IEND PNG ausente ou truncado.", code="MALFORMED_IMAGE")

        validate_image_dimensions(
            width=width,
            height=height,
            page_count=1,
            max_width=self._max_width,
            max_height=self._max_height,
            max_total_pixels=self._max_total_pixels,
            max_pages=self._max_pages,
        )
        return ImageMetadata(
            format=ImageFormat.PNG,
            mime_type=IMAGE_MIME_TYPES[ImageFormat.PNG],
            width=width,
            height=height,
            color_mode=color_mode,
            page_count=1,
            exif=exif,
        )

    def _inspect_webp(self, data: bytes, deadline: float) -> ImageMetadata:
        n = len(data)
        if n < 20:
            raise InvalidImageError("Cabeçalho WEBP truncado.", code="MALFORMED_IMAGE")
        riff_size = struct.unpack("<I", data[4:8])[0]
        if riff_size < 12 or riff_size > n - 8:
            raise InvalidImageError("Cabeçalho RIFF/WEBP inválido.", code="MALFORMED_IMAGE")
        pos = 12
        width = 0
        height = 0
        color_mode: str | None = None
        exif: dict[str, str | int | float | bool | None] = {}
        chunks = 0

        while pos + 8 <= n and chunks < _MAX_SCAN_SEGMENTS:
            _check_deadline(deadline)
            chunks += 1
            fourcc = data[pos : pos + 4]
            chunk_size = struct.unpack("<I", data[pos + 4 : pos + 8])[0]
            payload_start = pos + 8
            payload_end = payload_start + chunk_size
            if payload_end > n:
                raise InvalidImageError("Chunk WEBP truncado.", code="MALFORMED_IMAGE")
            payload = data[payload_start:payload_end]

            if fourcc == b"VP8X" and len(payload) >= 10:
                flags = payload[0]
                width = int.from_bytes(payload[4:7], "little") + 1
                height = int.from_bytes(payload[7:10], "little") + 1
                color_mode = "RGBA" if (flags & 0x10) else "RGB"
            elif fourcc == b"VP8L" and len(payload) >= 5 and width == 0:
                if payload[0] != 0x2F:
                    raise InvalidImageError("Assinatura VP8L inválida.", code="MALFORMED_IMAGE")
                bits = struct.unpack("<I", payload[1:5])[0]
                width = (bits & 0x3FFF) + 1
                height = ((bits >> 14) & 0x3FFF) + 1
                has_alpha = bool((bits >> 28) & 0x1)
                color_mode = "RGBA" if has_alpha else "RGB"
            elif fourcc == b"VP8 " and len(payload) >= 10 and width == 0:
                if payload[3:6] != b"\x9d\x01\x2a":
                    raise InvalidImageError("Start code VP8 inválido.", code="MALFORMED_IMAGE")
                width = struct.unpack("<H", payload[6:8])[0] & 0x3FFF
                height = struct.unpack("<H", payload[8:10])[0] & 0x3FFF
                color_mode = "RGB"
            elif fourcc == b"EXIF" and not exif:
                raw_exif = payload[6:] if payload.startswith(b"Exif\x00\x00") else payload
                exif, _ifd0, _endian, _next = _extract_safe_exif_from_tiff(
                    raw_exif, deadline=deadline, strict_header=False
                )

            pos = payload_end + (chunk_size & 1)

        if width <= 0 or height <= 0:
            raise InvalidImageError("Dimensões WEBP ausentes ou inválidas.", code="MALFORMED_IMAGE")
        validate_image_dimensions(
            width=width,
            height=height,
            page_count=1,
            max_width=self._max_width,
            max_height=self._max_height,
            max_total_pixels=self._max_total_pixels,
            max_pages=self._max_pages,
        )
        return ImageMetadata(
            format=ImageFormat.WEBP,
            mime_type=IMAGE_MIME_TYPES[ImageFormat.WEBP],
            width=width,
            height=height,
            color_mode=color_mode,
            page_count=1,
            exif=exif,
        )

    def _inspect_tiff(self, data: bytes, deadline: float) -> ImageMetadata:
        exif, ifd0, endian, next_ifd = _extract_safe_exif_from_tiff(
            data, deadline=deadline, strict_header=True
        )
        width = _read_ifd_dim(data, endian, ifd0, 256)
        height = _read_ifd_dim(data, endian, ifd0, 257)
        color_mode = _color_mode_from_tiff(data, endian, ifd0)
        validate_image_dimensions(
            width=width,
            height=height,
            page_count=1,
            max_width=self._max_width,
            max_height=self._max_height,
            max_total_pixels=self._max_total_pixels,
            max_pages=self._max_pages,
        )

        # Count additional pages safely with cycle protection & strict max_pages enforcement.
        first_offset = struct.unpack(f"{endian}I", data[4:8])[0]
        visited: set[int] = {first_offset}
        page_count = 1
        cursor = next_ifd
        while cursor != 0:
            _check_deadline(deadline)
            if cursor in visited:
                raise InvalidImageError("Ciclo detectado na cadeia IFD TIFF.", code="MALFORMED_IMAGE")
            visited.add(cursor)
            page_count += 1
            if page_count > self._max_pages:
                raise InvalidImageError(
                    f"Imagem TIFF multipágina excede o limite máximo de {self._max_pages} páginas.",
                    code="IMAGE_TOO_MANY_PAGES",
                )
            page_entries, cursor = _parse_ifd_entries(data, endian, cursor)
            p_w = _read_ifd_dim(data, endian, page_entries, 256)
            p_h = _read_ifd_dim(data, endian, page_entries, 257)
            validate_image_dimensions(
                width=p_w,
                height=p_h,
                page_count=page_count,
                max_width=self._max_width,
                max_height=self._max_height,
                max_total_pixels=self._max_total_pixels,
                max_pages=self._max_pages,
            )

        return ImageMetadata(
            format=ImageFormat.TIFF,
            mime_type=IMAGE_MIME_TYPES[ImageFormat.TIFF],
            width=width,
            height=height,
            color_mode=color_mode,
            page_count=page_count,
            exif=exif,
        )

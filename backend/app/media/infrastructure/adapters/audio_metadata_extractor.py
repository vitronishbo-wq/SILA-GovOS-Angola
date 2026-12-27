"""Bounded forensic audio metadata extractor (WAV, MP3, OGG, FLAC, M4A/MP4 audio).

Parses container/frame headers natively with zero full-audio decoding, and optionally
enriches missing metadata via `ffprobe` when installed (`shell=False`, clean env,
explicit timeout, POSIX `RLIMIT_CPU`/`RLIMIT_FSIZE`). Missing fields remain `None`.
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
import subprocess
import tempfile
import time
from typing import Any

from ...domain.contracts import AudioFormat, AudioMetadata, InvalidAudioError
from ...domain.policies import (
    AUDIO_MIME_TYPES,
    DEFAULT_AUDIO_TIMEOUT_SECONDS,
    DEFAULT_MAX_AUDIO_BYTES,
    DEFAULT_MAX_AUDIO_DURATION_SECONDS,
    validate_audio_duration,
    validate_audio_magic,
)
from .image_metadata_extractor import apply_resource_limits

_MAX_CHUNKS = 2048
ALLOWED_FFPROBE_PATHS: tuple[str, ...] = (
    "/usr/bin/ffprobe",
    "/usr/local/bin/ffprobe",
    "/opt/homebrew/bin/ffprobe",
)


def resolve_ffprobe_binary() -> str | None:
    """Resolve ffprobe strictly from a fixed absolute allowlist (zero PATH lookup)."""
    for candidate in ALLOWED_FFPROBE_PATHS:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None

# MPEG audio bitrates (kbps) keyed by (version_family, layer)
# version_family: 1 = MPEG1, 2 = MPEG2/2.5; layer: 1 = I, 2 = II, 3 = III
_MPEG_BITRATES: dict[tuple[int, int], tuple[int | None, ...]] = {
    (1, 1): (None, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448, None),
    (1, 2): (None, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384, None),
    (1, 3): (None, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, None),
    (2, 1): (None, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256, None),
    (2, 2): (None, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, None),
    (2, 3): (None, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, None),
}

_MPEG_SAMPLE_RATES: dict[int, tuple[int | None, ...]] = {
    3: (44100, 48000, 32000, None),  # MPEG1
    2: (22050, 24000, 16000, None),  # MPEG2
    0: (11025, 12000, 8000, None),   # MPEG2.5
}

_WAV_FORMAT_CODECS: dict[int, str] = {
    0x0001: "pcm",
    0x0003: "pcm_float",
    0x0006: "alaw",
    0x0007: "mulaw",
    0x0055: "mp3",
    0xFFFE: "pcm_extensible",
}


def _check_deadline(deadline: float) -> None:
    if time.monotonic() > deadline:
        raise InvalidAudioError(
            "Tempo limite excedido durante a inspecção do cabeçalho de áudio.",
            code="AUDIO_INSPECTION_TIMEOUT",
        )


def _round_opt(value: float | None, digits: int = 3) -> float | None:
    if value is None or value != value or value < 0 or value == float("inf"):
        return None
    return round(value, digits)


def _parse_wav(data: bytes, deadline: float) -> AudioMetadata:
    n = len(data)
    if n < 20:
        raise InvalidAudioError("Cabeçalho WAV truncado.", code="MALFORMED_AUDIO")
    riff_size = struct.unpack("<I", data[4:8])[0]
    if riff_size < 12 or riff_size > n - 8:
        raise InvalidAudioError("Cabeçalho RIFF/WAVE inválido.", code="MALFORMED_AUDIO")

    pos = 12
    chunks = 0
    seen_fmt = False
    sample_rate: int | None = None
    channels: int | None = None
    byte_rate: int | None = None
    bits_per_sample: int | None = None
    codec: str | None = None
    data_size: int | None = None

    while pos + 8 <= n and chunks < _MAX_CHUNKS:
        _check_deadline(deadline)
        chunks += 1
        chunk_id = data[pos : pos + 4]
        chunk_size = struct.unpack("<I", data[pos + 4 : pos + 8])[0]
        payload_start = pos + 8
        payload_end = payload_start + chunk_size
        if payload_end > n:
            raise InvalidAudioError("Chunk WAV truncado.", code="MALFORMED_AUDIO")
        if chunk_id == b"fmt ":
            if chunk_size < 16:
                raise InvalidAudioError("Chunk fmt WAV truncado.", code="MALFORMED_AUDIO")
            audio_fmt, num_ch, sr, br, _block_align, bps = struct.unpack(
                "<HHIIHH", data[payload_start : payload_start + 16]
            )
            if num_ch <= 0 or sr <= 0:
                raise InvalidAudioError("Parâmetros PCM WAV inválidos.", code="MALFORMED_AUDIO")
            seen_fmt = True
            channels = num_ch
            sample_rate = sr
            byte_rate = br if br > 0 else None
            bits_per_sample = bps if bps > 0 else None
            base_codec = _WAV_FORMAT_CODECS.get(audio_fmt)
            if base_codec == "pcm" and bits_per_sample:
                codec = f"pcm_s{bits_per_sample}le"
            elif base_codec == "pcm_float" and bits_per_sample:
                codec = f"pcm_f{bits_per_sample}le"
            else:
                codec = base_codec
        elif chunk_id == b"data":
            data_size = chunk_size
        pos = payload_end + (chunk_size & 1)

    if not seen_fmt:
        raise InvalidAudioError("Chunk fmt obrigatório ausente no WAV.", code="MALFORMED_AUDIO")

    duration: float | None = None
    if data_size is not None and byte_rate and byte_rate > 0:
        duration = _round_opt(data_size / byte_rate, 3)
    elif data_size is not None and sample_rate and channels and bits_per_sample:
        denom = sample_rate * channels * (bits_per_sample / 8.0)
        if denom > 0:
            duration = _round_opt(data_size / denom, 3)

    bitrate_kbps = _round_opt((byte_rate * 8) / 1000.0, 1) if byte_rate else None
    return AudioMetadata(
        format=AudioFormat.WAV,
        mime_type=AUDIO_MIME_TYPES[AudioFormat.WAV],
        duration_seconds=duration,
        sample_rate_hz=sample_rate,
        channels=channels,
        codec=codec,
        bitrate_kbps=bitrate_kbps,
    )


def _parse_flac(data: bytes, deadline: float) -> AudioMetadata:
    _check_deadline(deadline)
    if len(data) < 42:
        raise InvalidAudioError("Cabeçalho FLAC truncado.", code="MALFORMED_AUDIO")
    block_header = data[4]
    block_type = block_header & 0x7F
    block_len = int.from_bytes(data[5:8], "big")
    if block_type != 0 or block_len != 34 or 8 + block_len > len(data):
        raise InvalidAudioError("Bloco STREAMINFO FLAC ausente ou inválido.", code="MALFORMED_AUDIO")

    # Bytes 10..17 of STREAMINFO (offset 8+10=18):
    # 20 bits sample_rate | 3 bits (channels-1) | 5 bits (bps-1) | 36 bits total_samples
    packed = int.from_bytes(data[18:26], "big")
    sample_rate = (packed >> 44) & 0xFFFFF
    channels = ((packed >> 41) & 0x07) + 1
    total_samples = packed & 0xFFFFFFFFF
    if sample_rate <= 0 or channels <= 0:
        raise InvalidAudioError("Parâmetros STREAMINFO FLAC inválidos.", code="MALFORMED_AUDIO")

    duration = _round_opt(total_samples / sample_rate, 3) if total_samples > 0 else None
    bitrate_kbps = (
        _round_opt((len(data) * 8) / (duration * 1000.0), 1)
        if duration is not None and duration > 0
        else None
    )
    return AudioMetadata(
        format=AudioFormat.FLAC,
        mime_type=AUDIO_MIME_TYPES[AudioFormat.FLAC],
        duration_seconds=duration,
        sample_rate_hz=sample_rate,
        channels=channels,
        codec="flac",
        bitrate_kbps=bitrate_kbps,
    )


def _parse_ogg(data: bytes, deadline: float) -> AudioMetadata:
    n = len(data)
    if n < 28:
        raise InvalidAudioError("Cabeçalho OGG truncado.", code="MALFORMED_AUDIO")
    page_segs = data[26]
    header_end = 27 + page_segs
    if header_end > n:
        raise InvalidAudioError("Tabela de segmentos OGG truncada.", code="MALFORMED_AUDIO")
    body_size = sum(data[27:header_end])
    body_start = header_end
    body_end = body_start + body_size
    if body_end > n:
        raise InvalidAudioError("Corpo da página inicial OGG truncado.", code="MALFORMED_AUDIO")
    body = data[body_start:body_end]

    sample_rate: int | None = None
    channels: int | None = None
    codec: str | None = None
    bitrate_kbps: float | None = None
    preskip = 0

    if body.startswith(b"\x01vorbis") and len(body) >= 28:
        codec = "vorbis"
        channels = body[11] if body[11] > 0 else None
        sr = struct.unpack("<I", body[12:16])[0]
        sample_rate = sr if sr > 0 else None
        br_nom = struct.unpack("<i", body[20:24])[0]
        bitrate_kbps = _round_opt(br_nom / 1000.0, 1) if br_nom > 0 else None
    elif body.startswith(b"OpusHead") and len(body) >= 19:
        codec = "opus"
        channels = body[9] if body[9] > 0 else None
        preskip = struct.unpack("<H", body[10:12])[0]
        sample_rate = 48000  # RFC 7845 granule clock is always 48 kHz
    elif body.startswith(b"\x7fFLAC") and len(body) >= 51:
        codec = "flac"
        packed = int.from_bytes(body[27:35], "big")
        sr = (packed >> 44) & 0xFFFFF
        ch = ((packed >> 41) & 0x07) + 1
        sample_rate = sr if sr > 0 else None
        channels = ch if ch > 0 else None

    # Scan backwards (bounded) for the last valid OggS granule position.
    duration: float | None = None
    scan_start = max(0, n - 65536)
    last_idx = data.rfind(b"OggS", scan_start)
    checks = 0
    while last_idx >= 0 and checks < 64:
        _check_deadline(deadline)
        checks += 1
        if last_idx + 27 <= n and data[last_idx + 4] == 0:
            granule = struct.unpack("<q", data[last_idx + 6 : last_idx + 14])[0]
            if granule > 0 and sample_rate and sample_rate > 0:
                effective = max(0, granule - preskip) if codec == "opus" else granule
                duration = _round_opt(effective / sample_rate, 3)
                break
        if last_idx == 0:
            break
        last_idx = data.rfind(b"OggS", scan_start, last_idx)

    if bitrate_kbps is None and duration is not None and duration > 0:
        bitrate_kbps = _round_opt((n * 8) / (duration * 1000.0), 1)

    return AudioMetadata(
        format=AudioFormat.OGG,
        mime_type=AUDIO_MIME_TYPES[AudioFormat.OGG],
        duration_seconds=duration,
        sample_rate_hz=sample_rate,
        channels=channels,
        codec=codec,
        bitrate_kbps=bitrate_kbps,
    )


def _skip_id3v2(data: bytes) -> int:
    if len(data) < 10 or data[:3] != b"ID3":
        return 0
    if any(b >= 0x80 for b in data[6:10]):
        raise InvalidAudioError("Cabeçalho ID3v2 malformado.", code="MALFORMED_AUDIO")
    tag_size = (
        ((data[6] & 0x7F) << 21)
        | ((data[7] & 0x7F) << 14)
        | ((data[8] & 0x7F) << 7)
        | (data[9] & 0x7F)
    )
    has_footer = bool(data[5] & 0x10)
    total = 10 + tag_size + (10 if has_footer else 0)
    if total > len(data):
        raise InvalidAudioError("Tag ID3v2 truncada.", code="MALFORMED_AUDIO")
    return total


def _parse_mp3(data: bytes, deadline: float) -> AudioMetadata:
    n = len(data)
    offset = _skip_id3v2(data)
    audio_bytes_len = max(0, n - offset)
    search_end = min(n - 4, offset + 65536)

    found_pos: int | None = None
    version_bits = 0
    layer_bits = 0
    bitrate_kbps_int = 0
    sample_rate = 0
    channels = 0
    layer = 0
    version_family = 0

    pos = offset
    while pos <= search_end:
        _check_deadline(deadline)
        if data[pos] == 0xFF and (data[pos + 1] & 0xE0) == 0xE0:
            vb = (data[pos + 1] >> 3) & 0x03
            lb = (data[pos + 1] >> 1) & 0x03
            bi = (data[pos + 2] >> 4) & 0x0F
            si = (data[pos + 2] >> 2) & 0x03
            if vb != 1 and lb != 0 and bi not in (0, 15) and si != 3:
                vf = 1 if vb == 3 else 2
                ly = 4 - lb  # 3->I, 2->II, 1->III
                br = _MPEG_BITRATES[(vf, ly)][bi]
                sr = _MPEG_SAMPLE_RATES[vb][si]
                if br and sr:
                    found_pos = pos
                    version_bits = vb
                    layer_bits = lb
                    bitrate_kbps_int = br
                    sample_rate = sr
                    channels = 1 if ((data[pos + 3] >> 6) & 0x03) == 3 else 2
                    layer = ly
                    version_family = vf
                    break
        pos += 1

    if found_pos is None:
        raise InvalidAudioError("Frame de áudio MPEG/MP3 válido não encontrado.", code="MALFORMED_AUDIO")

    codec = {1: "mp1", 2: "mp2", 3: "mp3"}[layer]
    duration: float | None = None

    # Check Xing/Info VBR header for exact frame count when present.
    if layer == 3:
        if version_bits == 3:
            side_info = 17 if channels == 1 else 32
            samples_per_frame = 1152
        else:
            side_info = 9 if channels == 1 else 17
            samples_per_frame = 576
        xing_off = found_pos + 4 + side_info
        if xing_off + 12 <= n and data[xing_off : xing_off + 4] in (b"Xing", b"Info"):
            flags = struct.unpack(">I", data[xing_off + 4 : xing_off + 8])[0]
            if flags & 0x01:
                total_frames = struct.unpack(">I", data[xing_off + 8 : xing_off + 12])[0]
                if total_frames > 0:
                    duration = _round_opt((total_frames * samples_per_frame) / sample_rate, 3)

    if duration is None and bitrate_kbps_int > 0 and audio_bytes_len > 0:
        _ = (version_family, layer_bits)
        duration = _round_opt((audio_bytes_len * 8) / (bitrate_kbps_int * 1000.0), 3)

    return AudioMetadata(
        format=AudioFormat.MP3,
        mime_type=AUDIO_MIME_TYPES[AudioFormat.MP3],
        duration_seconds=duration,
        sample_rate_hz=sample_rate,
        channels=channels,
        codec=codec,
        bitrate_kbps=float(bitrate_kbps_int),
    )


def _scan_mp4_boxes(
    data: bytes,
    start: int,
    end: int,
    deadline: float,
    depth: int = 0,
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if depth > 6:
        return out
    pos = start
    boxes = 0
    while pos + 8 <= end and boxes < _MAX_CHUNKS:
        _check_deadline(deadline)
        boxes += 1
        box_size = struct.unpack(">I", data[pos : pos + 4])[0]
        box_type = data[pos + 4 : pos + 8]
        header_size = 8
        if box_size == 1:
            if pos + 16 > end:
                raise InvalidAudioError("Box MP4/M4A 64-bit truncado.", code="MALFORMED_AUDIO")
            box_size = struct.unpack(">Q", data[pos + 8 : pos + 16])[0]
            header_size = 16
        elif box_size == 0:
            box_size = end - pos
        if box_size < header_size or pos + box_size > end:
            raise InvalidAudioError("Box MP4/M4A com tamanho inválido.", code="MALFORMED_AUDIO")

        payload_start = pos + header_size
        payload_end = pos + box_size
        payload_len = payload_end - payload_start

        if box_type in (b"moov", b"trak", b"mdia", b"minf", b"stbl"):
            nested = _scan_mp4_boxes(data, payload_start, payload_end, deadline, depth + 1)
            for k, v in nested.items():
                out.setdefault(k, v)
        elif box_type == b"mvhd" and payload_len >= 20:
            version = data[payload_start]
            if version == 0 and payload_len >= 20:
                timescale, dur = struct.unpack(">II", data[payload_start + 12 : payload_start + 20])
                if timescale > 0:
                    out["duration_seconds"] = _round_opt(dur / timescale, 3)
            elif version == 1 and payload_len >= 32:
                timescale, dur = struct.unpack(">IQ", data[payload_start + 20 : payload_start + 32])
                if timescale > 0:
                    out["duration_seconds"] = _round_opt(dur / timescale, 3)
        elif box_type == b"mdhd" and payload_len >= 20:
            version = data[payload_start]
            if version == 0 and payload_len >= 20:
                timescale, dur = struct.unpack(">II", data[payload_start + 12 : payload_start + 20])
                if timescale > 0:
                    out.setdefault("sample_rate_hz", timescale)
                    out.setdefault("duration_seconds", _round_opt(dur / timescale, 3))
        elif box_type == b"stsd" and payload_len >= 16:
            entry_type = data[payload_start + 12 : payload_start + 16]
            if entry_type in (b"mp4a", b"alac", b"Opus", b"fLaC"):
                out["codec"] = entry_type.decode("ascii", errors="ignore").lower()
                if payload_len >= 44:
                    ch = struct.unpack(">H", data[payload_start + 32 : payload_start + 34])[0]
                    sr_fixed = struct.unpack(">I", data[payload_start + 40 : payload_start + 44])[0] >> 16
                    if ch > 0:
                        out["channels"] = ch
                    if sr_fixed > 0:
                        out["sample_rate_hz"] = sr_fixed

        pos = payload_end
    return out


def _parse_m4a(data: bytes, deadline: float) -> AudioMetadata:
    if len(data) < 12:
        raise InvalidAudioError("Cabeçalho M4A/MP4 truncado.", code="MALFORMED_AUDIO")
    parsed = _scan_mp4_boxes(data, 0, len(data), deadline)
    duration = parsed.get("duration_seconds")
    bitrate_kbps = (
        _round_opt((len(data) * 8) / (duration * 1000.0), 1)
        if isinstance(duration, (int, float)) and duration > 0
        else None
    )
    return AudioMetadata(
        format=AudioFormat.M4A,
        mime_type=AUDIO_MIME_TYPES[AudioFormat.M4A],
        duration_seconds=duration,
        sample_rate_hz=parsed.get("sample_rate_hz"),
        channels=parsed.get("channels"),
        codec=parsed.get("codec"),
        bitrate_kbps=bitrate_kbps,
    )


def _probe_with_ffprobe(
    data: bytes,
    *,
    timeout_seconds: float,
    max_fsize_bytes: int,
) -> dict[str, Any] | None:
    ffprobe_bin = resolve_ffprobe_binary()
    if not ffprobe_bin:
        return None
    tmp_path: str | None = None
    try:
        fd, tmp_path = tempfile.mkstemp(prefix="sinse-audio-probe-")
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        cpu_limit = max(1, int(timeout_seconds) + 1)

        def _preexec() -> None:
            apply_resource_limits(cpu_seconds=cpu_limit, max_fsize_bytes=max_fsize_bytes)

        proc = subprocess.run(
            [
                ffprobe_bin,
                "-v", "error",
                "-select_streams", "a:0",
                "-show_entries", "stream=codec_name,sample_rate,channels,bit_rate,duration:format=duration,bit_rate",
                "-of", "json",
                tmp_path,
            ],
            shell=False,
            env={"LC_ALL": "C"},
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
            preexec_fn=_preexec if os.name == "posix" else None,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return None
        parsed = json.loads(proc.stdout)
        streams = parsed.get("streams") or []
        fmt = parsed.get("format") or {}
        if not streams:
            return None
        stream = streams[0]
        dur_raw = stream.get("duration") or fmt.get("duration")
        br_raw = stream.get("bit_rate") or fmt.get("bit_rate")
        sr_raw = stream.get("sample_rate")
        ch_raw = stream.get("channels")
        codec_raw = stream.get("codec_name")
        return {
            "duration_seconds": _round_opt(float(dur_raw), 3) if dur_raw is not None else None,
            "sample_rate_hz": int(sr_raw) if sr_raw is not None and int(sr_raw) > 0 else None,
            "channels": int(ch_raw) if ch_raw is not None and int(ch_raw) > 0 else None,
            "codec": str(codec_raw).strip()[:64] if codec_raw else None,
            "bitrate_kbps": _round_opt(float(br_raw) / 1000.0, 1) if br_raw is not None and float(br_raw) > 0 else None,
        }
    except (OSError, ValueError, subprocess.TimeoutExpired, json.JSONDecodeError):
        return None
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


class BoundedAudioMetadataExtractor:
    """Safe bounded forensic inspector for WAV, MP3, OGG, FLAC, and M4A/MP4 audio."""

    extractor_name = "sinse-audio-header"
    extractor_version = "1.0"

    def __init__(
        self,
        *,
        max_input_bytes: int = DEFAULT_MAX_AUDIO_BYTES,
        max_duration_seconds: float = DEFAULT_MAX_AUDIO_DURATION_SECONDS,
        timeout_seconds: float = DEFAULT_AUDIO_TIMEOUT_SECONDS,
        enable_ffprobe: bool = True,
    ) -> None:
        self._max_input_bytes = max_input_bytes
        self._max_duration_seconds = float(max_duration_seconds)
        self._timeout_seconds = max(0.05, float(timeout_seconds))
        self._enable_ffprobe = enable_ffprobe

    def inspect_audio(
        self,
        *,
        asset_id: str,
        audio_bytes: bytes,
        expected_sha256: str,
    ) -> AudioMetadata:
        _ = asset_id
        fmt = validate_audio_magic(audio_bytes, max_bytes=self._max_input_bytes)
        actual_sha = hashlib.sha256(audio_bytes).hexdigest()
        if expected_sha256 and actual_sha != expected_sha256:
            raise InvalidAudioError(
                "Integridade SHA-256 inválida durante inspecção do áudio.",
                code="SHA256_MISMATCH",
            )
        deadline = time.monotonic() + self._timeout_seconds

        if fmt == AudioFormat.WAV:
            meta = _parse_wav(audio_bytes, deadline)
        elif fmt == AudioFormat.FLAC:
            meta = _parse_flac(audio_bytes, deadline)
        elif fmt == AudioFormat.OGG:
            meta = _parse_ogg(audio_bytes, deadline)
        elif fmt == AudioFormat.MP3:
            meta = _parse_mp3(audio_bytes, deadline)
        else:
            meta = _parse_m4a(audio_bytes, deadline)

        if self._enable_ffprobe and (
            meta.duration_seconds is None
            or meta.sample_rate_hz is None
            or meta.channels is None
            or meta.codec is None
            or meta.bitrate_kbps is None
        ):
            probed = _probe_with_ffprobe(
                audio_bytes,
                timeout_seconds=self._timeout_seconds,
                max_fsize_bytes=max(2 * 1024 * 1024, self._max_input_bytes * 2),
            )
            if probed:
                meta = AudioMetadata(
                    format=meta.format,
                    mime_type=meta.mime_type,
                    duration_seconds=meta.duration_seconds if meta.duration_seconds is not None else probed["duration_seconds"],
                    sample_rate_hz=meta.sample_rate_hz if meta.sample_rate_hz is not None else probed["sample_rate_hz"],
                    channels=meta.channels if meta.channels is not None else probed["channels"],
                    codec=meta.codec if meta.codec is not None else probed["codec"],
                    bitrate_kbps=meta.bitrate_kbps if meta.bitrate_kbps is not None else probed["bitrate_kbps"],
                )

        validate_audio_duration(meta.duration_seconds, max_duration_seconds=self._max_duration_seconds)
        return meta

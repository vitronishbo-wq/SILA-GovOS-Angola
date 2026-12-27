"""Bounded forensic video metadata extractor (MP4, WEBM, MKV, MOV).

Parses ISO BMFF (MP4/MOV) boxes and EBML/Matroska (WEBM/MKV) headers natively with
zero full-video decoding or synthetic frame generation. Optionally enriches missing
metadata via allowlisted `ffprobe` (`shell=False`, clean env, explicit timeout,
POSIX `RLIMIT_CPU`/`RLIMIT_FSIZE`, temp file removed in `finally`).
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

from ...domain.contracts import InvalidVideoError, VideoFormat, VideoMetadata
from ...domain.policies import (
    DEFAULT_MAX_VIDEO_BYTES,
    DEFAULT_MAX_VIDEO_DURATION_SECONDS,
    DEFAULT_MAX_VIDEO_HEIGHT,
    DEFAULT_MAX_VIDEO_PIXELS,
    DEFAULT_MAX_VIDEO_STREAMS,
    DEFAULT_MAX_VIDEO_WIDTH,
    DEFAULT_VIDEO_TIMEOUT_SECONDS,
    VIDEO_MIME_TYPES,
    validate_video_dimensions,
    validate_video_duration,
    validate_video_magic,
    validate_video_stream_count,
)
from .audio_metadata_extractor import resolve_ffprobe_binary
from .image_metadata_extractor import apply_resource_limits

_MAX_BOXES = 2048
_MAX_EBML_ELEMENTS = 4096

_MATROSKA_CODEC_MAP: dict[str, str] = {
    "V_VP8": "vp8",
    "V_VP9": "vp9",
    "V_AV1": "av1",
    "V_MPEG4/ISO/AVC": "h264",
    "V_MPEGH/ISO/HEVC": "hevc",
    "V_MPEG4/ISO/ASP": "mpeg4",
    "A_OPUS": "opus",
    "A_VORBIS": "vorbis",
    "A_AAC": "aac",
    "A_FLAC": "flac",
    "A_MPEG/L3": "mp3",
    "A_AC3": "ac3",
    "A_EAC3": "eac3",
}

_MP4_VIDEO_CODECS = frozenset({b"avc1", b"avc3", b"hvc1", b"hev1", b"vp09", b"vp08", b"av01", b"mp4v"})
_MP4_AUDIO_CODECS = frozenset({b"mp4a", b"alac", b"Opus", b"ac-3", b"ec-3", b"fLaC"})


def _check_deadline(deadline: float) -> None:
    if time.monotonic() > deadline:
        raise InvalidVideoError(
            "Tempo limite excedido durante a inspecção do contentor de vídeo.",
            code="VIDEO_INSPECTION_TIMEOUT",
        )


def _round_opt(value: float | None, digits: int = 3) -> float | None:
    if value is None or value != value or value < 0 or value == float("inf"):
        return None
    return round(value, digits)


def _parse_fps_ratio(raw: object) -> float | None:
    if not isinstance(raw, str) or "/" not in raw:
        return None
    parts = raw.split("/", 1)
    try:
        num = float(parts[0])
        den = float(parts[1])
    except ValueError:
        return None
    if den <= 0 or num <= 0:
        return None
    fps = num / den
    if fps != fps or fps > 1000.0:
        return None
    return round(fps, 3)


def _normalize_ebml_codec(raw_bytes: bytes) -> str | None:
    raw_str = raw_bytes.split(b"\x00", 1)[0].decode("ascii", errors="ignore").strip()
    if not raw_str:
        return None
    return _MATROSKA_CODEC_MAP.get(raw_str, raw_str[:64].lower())


def _parse_mp4_boxes(
    data: bytes,
    start: int,
    end: int,
    deadline: float,
    max_streams: int,
    state: dict[str, Any],
    depth: int = 0,
    track: dict[str, Any] | None = None,
) -> None:
    if depth > 6:
        return
    pos = start
    boxes = 0
    while pos + 8 <= end and boxes < _MAX_BOXES:
        _check_deadline(deadline)
        boxes += 1
        box_size = struct.unpack(">I", data[pos : pos + 4])[0]
        box_type = data[pos + 4 : pos + 8]
        header_size = 8
        if box_size == 1:
            if pos + 16 > end:
                raise InvalidVideoError("Box MP4/MOV 64-bit truncado.", code="MALFORMED_VIDEO")
            box_size = struct.unpack(">Q", data[pos + 8 : pos + 16])[0]
            header_size = 16
        elif box_size == 0:
            box_size = end - pos
        if box_size < header_size or pos + box_size > end:
            raise InvalidVideoError("Box MP4/MOV com tamanho inválido.", code="MALFORMED_VIDEO")

        payload_start = pos + header_size
        payload_end = pos + box_size
        payload_len = payload_end - payload_start

        if box_type == b"trak":
            state["stream_count"] += 1
            if state["stream_count"] > max_streams:
                raise InvalidVideoError(
                    f"Contagem de streams excede o limite máximo de {max_streams}.",
                    code="VIDEO_TOO_MANY_STREAMS",
                )
            new_track: dict[str, Any] = {}
            _parse_mp4_boxes(data, payload_start, payload_end, deadline, max_streams, state, depth + 1, new_track)
            handler = new_track.get("handler")
            if handler == "vide":
                if state["width"] is None and new_track.get("width"):
                    state["width"] = new_track["width"]
                if state["height"] is None and new_track.get("height"):
                    state["height"] = new_track["height"]
                if state["video_codec"] is None and new_track.get("codec"):
                    state["video_codec"] = new_track["codec"]
                if state["frame_rate"] is None and new_track.get("frame_rate"):
                    state["frame_rate"] = new_track["frame_rate"]
            elif handler == "soun":
                if state["audio_codec"] is None and new_track.get("codec"):
                    state["audio_codec"] = new_track["codec"]
            else:
                # Fallback if hdlr absent in minimal container
                if state["width"] is None and new_track.get("width"):
                    state["width"] = new_track["width"]
                if state["height"] is None and new_track.get("height"):
                    state["height"] = new_track["height"]
                if state["video_codec"] is None and new_track.get("video_codec"):
                    state["video_codec"] = new_track["video_codec"]
                if state["audio_codec"] is None and new_track.get("audio_codec"):
                    state["audio_codec"] = new_track["audio_codec"]
        elif box_type in (b"moov", b"mdia", b"minf", b"stbl"):
            _parse_mp4_boxes(data, payload_start, payload_end, deadline, max_streams, state, depth + 1, track)
        elif box_type == b"mvhd" and payload_len >= 20:
            version = data[payload_start]
            if version == 0 and payload_len >= 20:
                timescale, dur = struct.unpack(">II", data[payload_start + 12 : payload_start + 20])
                if timescale > 0 and dur > 0:
                    state["duration_seconds"] = _round_opt(dur / timescale, 3)
            elif version == 1 and payload_len >= 32:
                timescale, dur = struct.unpack(">IQ", data[payload_start + 20 : payload_start + 32])
                if timescale > 0 and dur > 0:
                    state["duration_seconds"] = _round_opt(dur / timescale, 3)
        elif box_type == b"tkhd" and track is not None and payload_len >= 84:
            version = data[payload_start]
            if version == 0 and payload_len >= 84:
                w_fixed, h_fixed = struct.unpack(">II", data[payload_start + 76 : payload_start + 84])
                w, h = w_fixed >> 16, h_fixed >> 16
                if w > 0 and h > 0:
                    track["width"] = w
                    track["height"] = h
            elif version == 1 and payload_len >= 96:
                w_fixed, h_fixed = struct.unpack(">II", data[payload_start + 88 : payload_start + 96])
                w, h = w_fixed >> 16, h_fixed >> 16
                if w > 0 and h > 0:
                    track["width"] = w
                    track["height"] = h
        elif box_type == b"hdlr" and track is not None and payload_len >= 12:
            handler_type = data[payload_start + 8 : payload_start + 12].decode("ascii", errors="ignore")
            if handler_type in ("vide", "soun", "subt", "text"):
                track["handler"] = handler_type
        elif box_type == b"mdhd" and track is not None and payload_len >= 20:
            version = data[payload_start]
            if version == 0:
                timescale, dur = struct.unpack(">II", data[payload_start + 12 : payload_start + 20])
                if timescale > 0:
                    track["timescale"] = timescale
                    if dur > 0 and state["duration_seconds"] is None:
                        state["duration_seconds"] = _round_opt(dur / timescale, 3)
            elif version == 1 and payload_len >= 32:
                timescale, dur = struct.unpack(">IQ", data[payload_start + 20 : payload_start + 32])
                if timescale > 0:
                    track["timescale"] = timescale
                    if dur > 0 and state["duration_seconds"] is None:
                        state["duration_seconds"] = _round_opt(dur / timescale, 3)
        elif box_type == b"stts" and track is not None and payload_len >= 16:
            entry_count = struct.unpack(">I", data[payload_start + 4 : payload_start + 8])[0]
            ts = track.get("timescale")
            if entry_count >= 1 and ts and ts > 0:
                sample_count, sample_delta = struct.unpack(">II", data[payload_start + 8 : payload_start + 16])
                if sample_count > 0 and sample_delta > 0:
                    fps = _round_opt(ts / sample_delta, 3)
                    if fps is not None and 0.1 <= fps <= 1000.0:
                        track["frame_rate"] = fps
        elif box_type == b"stsd" and track is not None and payload_len >= 16:
            entry_type = data[payload_start + 12 : payload_start + 16]
            if entry_type in _MP4_VIDEO_CODECS:
                codec_name = entry_type.decode("ascii", errors="ignore").lower()
                track["codec"] = codec_name
                track["video_codec"] = codec_name
                if payload_len >= 44:
                    w = struct.unpack(">H", data[payload_start + 40 : payload_start + 42])[0]
                    h = struct.unpack(">H", data[payload_start + 42 : payload_start + 44])[0]
                    if w > 0 and h > 0 and not track.get("width"):
                        track["width"] = w
                        track["height"] = h
            elif entry_type in _MP4_AUDIO_CODECS:
                codec_name = entry_type.decode("ascii", errors="ignore").lower()
                track["codec"] = codec_name
                track["audio_codec"] = codec_name

        pos = payload_end


def _parse_isobmff(data: bytes, fmt: VideoFormat, deadline: float, max_streams: int) -> VideoMetadata:
    if len(data) < 12:
        raise InvalidVideoError("Cabeçalho MP4/MOV truncado.", code="MALFORMED_VIDEO")
    state: dict[str, Any] = {
        "duration_seconds": None,
        "width": None,
        "height": None,
        "frame_rate": None,
        "video_codec": None,
        "audio_codec": None,
        "stream_count": 0,
    }
    _parse_mp4_boxes(data, 0, len(data), deadline, max_streams, state)
    return VideoMetadata(
        format=fmt,
        mime_type=VIDEO_MIME_TYPES[fmt],
        duration_seconds=state["duration_seconds"],
        width=state["width"],
        height=state["height"],
        frame_rate=state["frame_rate"],
        video_codec=state["video_codec"],
        audio_codec=state["audio_codec"],
        stream_count=state["stream_count"] if state["stream_count"] > 0 else None,
    )


def _read_ebml_id(data: bytes, pos: int, end: int) -> tuple[int, int]:
    if pos >= end:
        raise InvalidVideoError("Elemento EBML truncado.", code="MALFORMED_VIDEO")
    first = data[pos]
    if first == 0:
        raise InvalidVideoError("ID EBML inválido.", code="MALFORMED_VIDEO")
    mask = 0x80
    length = 1
    while length <= 4 and not (first & mask):
        mask >>= 1
        length += 1
    if length > 4 or pos + length > end:
        raise InvalidVideoError("ID EBML truncado ou fora dos limites.", code="MALFORMED_VIDEO")
    elem_id = int.from_bytes(data[pos : pos + length], "big")
    return elem_id, pos + length


def _read_ebml_size(data: bytes, pos: int, end: int) -> tuple[int | None, int]:
    if pos >= end:
        raise InvalidVideoError("Tamanho EBML truncado.", code="MALFORMED_VIDEO")
    first = data[pos]
    if first == 0:
        raise InvalidVideoError("Tamanho EBML inválido.", code="MALFORMED_VIDEO")
    mask = 0x80
    length = 1
    while length <= 8 and not (first & mask):
        mask >>= 1
        length += 1
    if length > 8 or pos + length > end:
        raise InvalidVideoError("Tamanho EBML truncado ou fora dos limites.", code="MALFORMED_VIDEO")
    val = first & (mask - 1)
    for i in range(1, length):
        val = (val << 8) | data[pos + i]
    unknown_sentinel = (1 << (7 * length)) - 1
    if val == unknown_sentinel:
        return None, pos + length
    return val, pos + length


def _read_ebml_uint(payload: bytes) -> int | None:
    if not payload or len(payload) > 8:
        return None
    return int.from_bytes(payload, "big")


def _read_ebml_float(payload: bytes) -> float | None:
    if len(payload) == 4:
        return struct.unpack(">f", payload)[0]
    if len(payload) == 8:
        return struct.unpack(">d", payload)[0]
    return None


def _scan_ebml(
    data: bytes,
    start: int,
    end: int,
    deadline: float,
    max_streams: int,
    state: dict[str, Any],
    depth: int = 0,
    track: dict[str, Any] | None = None,
) -> None:
    if depth > 6:
        return
    pos = start
    while pos < end and state["elements"] < _MAX_EBML_ELEMENTS:
        _check_deadline(deadline)
        state["elements"] += 1
        elem_id, next_pos = _read_ebml_id(data, pos, end)
        elem_size, data_start = _read_ebml_size(data, next_pos, end)
        if elem_size is None:
            data_end = end
        else:
            data_end = data_start + elem_size
            if data_end > end:
                raise InvalidVideoError("Corpo de elemento EBML truncado.", code="MALFORMED_VIDEO")

        if elem_id == 0x1A45DFA3:  # EBML Header
            pos = data_end
            continue
        if elem_id in (0x18538067, 0x1549A966, 0x1654AE6B, 0xE0):
            # Segment, Info, Tracks, Video
            _scan_ebml(data, data_start, data_end, deadline, max_streams, state, depth + 1, track)
        elif elem_id == 0xAE:  # TrackEntry
            state["stream_count"] += 1
            if state["stream_count"] > max_streams:
                raise InvalidVideoError(
                    f"Contagem de streams excede o limite máximo de {max_streams}.",
                    code="VIDEO_TOO_MANY_STREAMS",
                )
            new_track: dict[str, Any] = {}
            _scan_ebml(data, data_start, data_end, deadline, max_streams, state, depth + 1, new_track)
            ttype = new_track.get("track_type")
            if ttype == 1:  # video
                if state["width"] is None and new_track.get("width"):
                    state["width"] = new_track["width"]
                if state["height"] is None and new_track.get("height"):
                    state["height"] = new_track["height"]
                if state["video_codec"] is None and new_track.get("codec"):
                    state["video_codec"] = new_track["codec"]
                if state["frame_rate"] is None and new_track.get("frame_rate"):
                    state["frame_rate"] = new_track["frame_rate"]
            elif ttype == 2:  # audio
                if state["audio_codec"] is None and new_track.get("codec"):
                    state["audio_codec"] = new_track["codec"]
        elif elem_id == 0x2AD7B1:  # TimecodeScale
            scale = _read_ebml_uint(data[data_start:data_end])
            if scale and scale > 0:
                state["timecode_scale"] = scale
        elif elem_id == 0x4489:  # Duration
            raw_dur = _read_ebml_float(data[data_start:data_end])
            if raw_dur is not None and raw_dur > 0:
                state["raw_duration"] = raw_dur
        elif elem_id == 0x83 and track is not None:  # TrackType
            track["track_type"] = _read_ebml_uint(data[data_start:data_end])
        elif elem_id == 0x86 and track is not None:  # CodecID
            track["codec"] = _normalize_ebml_codec(data[data_start:data_end])
        elif elem_id == 0x23E383 and track is not None:  # DefaultDuration (ns)
            def_dur = _read_ebml_uint(data[data_start:data_end])
            if def_dur and def_dur > 0:
                fps = _round_opt(1_000_000_000.0 / def_dur, 3)
                if fps is not None and 0.1 <= fps <= 1000.0:
                    track["frame_rate"] = fps
        elif elem_id == 0xB0 and track is not None:  # PixelWidth
            w = _read_ebml_uint(data[data_start:data_end])
            if w and w > 0:
                track["width"] = w
        elif elem_id == 0xBA and track is not None:  # PixelHeight
            h = _read_ebml_uint(data[data_start:data_end])
            if h and h > 0:
                track["height"] = h

        pos = data_end


def _parse_ebml(data: bytes, fmt: VideoFormat, deadline: float, max_streams: int) -> VideoMetadata:
    if len(data) < 12:
        raise InvalidVideoError("Cabeçalho EBML/WEBM/MKV truncado.", code="MALFORMED_VIDEO")
    state: dict[str, Any] = {
        "elements": 0,
        "timecode_scale": 1_000_000,
        "raw_duration": None,
        "width": None,
        "height": None,
        "frame_rate": None,
        "video_codec": None,
        "audio_codec": None,
        "stream_count": 0,
    }
    _scan_ebml(data, 0, len(data), deadline, max_streams, state)
    duration: float | None = None
    if state["raw_duration"] is not None:
        duration = _round_opt((state["raw_duration"] * state["timecode_scale"]) / 1_000_000_000.0, 3)
    return VideoMetadata(
        format=fmt,
        mime_type=VIDEO_MIME_TYPES[fmt],
        duration_seconds=duration,
        width=state["width"],
        height=state["height"],
        frame_rate=state["frame_rate"],
        video_codec=state["video_codec"],
        audio_codec=state["audio_codec"],
        stream_count=state["stream_count"] if state["stream_count"] > 0 else None,
    )


def _probe_video_with_ffprobe(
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
        fd, tmp_path = tempfile.mkstemp(prefix="sinse-video-probe-")
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        cpu_limit = max(1, int(timeout_seconds) + 1)

        def _preexec() -> None:
            apply_resource_limits(cpu_seconds=cpu_limit, max_fsize_bytes=max_fsize_bytes)

        proc = subprocess.run(
            [
                ffprobe_bin,
                "-v", "error",
                "-show_entries", "stream=codec_type,codec_name,width,height,r_frame_rate,avg_frame_rate,duration:format=duration,nb_streams",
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
        if not isinstance(streams, list):
            return None

        width: int | None = None
        height: int | None = None
        frame_rate: float | None = None
        video_codec: str | None = None
        audio_codec: str | None = None
        dur_val: float | None = None

        for stream in streams:
            if not isinstance(stream, dict):
                continue
            ctype = stream.get("codec_type")
            if ctype == "video":
                if video_codec is None and stream.get("codec_name"):
                    video_codec = str(stream["codec_name"]).strip()[:64]
                if width is None and stream.get("width") is not None:
                    w = int(stream["width"])
                    width = w if w > 0 else None
                if height is None and stream.get("height") is not None:
                    h = int(stream["height"])
                    height = h if h > 0 else None
                if frame_rate is None:
                    frame_rate = _parse_fps_ratio(stream.get("avg_frame_rate")) or _parse_fps_ratio(
                        stream.get("r_frame_rate")
                    )
                if dur_val is None and stream.get("duration") is not None:
                    dur_val = _round_opt(float(stream["duration"]), 3)
            elif ctype == "audio":
                if audio_codec is None and stream.get("codec_name"):
                    audio_codec = str(stream["codec_name"]).strip()[:64]

        if dur_val is None and fmt.get("duration") is not None:
            dur_val = _round_opt(float(fmt["duration"]), 3)
        nb_streams = fmt.get("nb_streams")
        stream_count = int(nb_streams) if nb_streams is not None and int(nb_streams) > 0 else (len(streams) or None)

        return {
            "duration_seconds": dur_val,
            "width": width,
            "height": height,
            "frame_rate": frame_rate,
            "video_codec": video_codec,
            "audio_codec": audio_codec,
            "stream_count": stream_count,
        }
    except (OSError, ValueError, subprocess.TimeoutExpired, json.JSONDecodeError):
        return None
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


class BoundedVideoMetadataExtractor:
    """Safe bounded forensic inspector for MP4, WEBM, MKV, and MOV video containers."""

    extractor_name = "sinse-video-header"
    extractor_version = "1.0"

    def __init__(
        self,
        *,
        max_input_bytes: int = DEFAULT_MAX_VIDEO_BYTES,
        max_width: int = DEFAULT_MAX_VIDEO_WIDTH,
        max_height: int = DEFAULT_MAX_VIDEO_HEIGHT,
        max_total_pixels: int = DEFAULT_MAX_VIDEO_PIXELS,
        max_duration_seconds: float = DEFAULT_MAX_VIDEO_DURATION_SECONDS,
        max_streams: int = DEFAULT_MAX_VIDEO_STREAMS,
        timeout_seconds: float = DEFAULT_VIDEO_TIMEOUT_SECONDS,
        enable_ffprobe: bool = True,
    ) -> None:
        self._max_input_bytes = max_input_bytes
        self._max_width = max_width
        self._max_height = max_height
        self._max_total_pixels = max_total_pixels
        self._max_duration_seconds = float(max_duration_seconds)
        self._max_streams = max_streams
        self._timeout_seconds = max(0.05, float(timeout_seconds))
        self._enable_ffprobe = enable_ffprobe

    def inspect_video(
        self,
        *,
        asset_id: str,
        video_bytes: bytes,
        expected_sha256: str,
    ) -> VideoMetadata:
        _ = asset_id
        fmt = validate_video_magic(video_bytes, max_bytes=self._max_input_bytes)
        actual_sha = hashlib.sha256(video_bytes).hexdigest()
        if expected_sha256 and actual_sha != expected_sha256:
            raise InvalidVideoError(
                "Integridade SHA-256 inválida durante inspecção do vídeo.",
                code="SHA256_MISMATCH",
            )
        deadline = time.monotonic() + self._timeout_seconds

        if fmt in (VideoFormat.MP4, VideoFormat.MOV):
            meta = _parse_isobmff(video_bytes, fmt, deadline, self._max_streams)
        else:
            meta = _parse_ebml(video_bytes, fmt, deadline, self._max_streams)

        # Pre-gate: reject excessive native headers immediately BEFORE spawning ffprobe.
        validate_video_dimensions(
            width=meta.width,
            height=meta.height,
            max_width=self._max_width,
            max_height=self._max_height,
            max_total_pixels=self._max_total_pixels,
        )
        validate_video_stream_count(meta.stream_count, max_streams=self._max_streams)
        validate_video_duration(meta.duration_seconds, max_duration_seconds=self._max_duration_seconds)

        if self._enable_ffprobe and (
            meta.duration_seconds is None
            or meta.width is None
            or meta.height is None
            or meta.frame_rate is None
            or meta.video_codec is None
            or meta.stream_count is None
        ):
            probed = _probe_video_with_ffprobe(
                video_bytes,
                timeout_seconds=self._timeout_seconds,
                max_fsize_bytes=max(2 * 1024 * 1024, self._max_input_bytes * 2),
            )
            if probed:
                meta = VideoMetadata(
                    format=meta.format,
                    mime_type=meta.mime_type,
                    duration_seconds=meta.duration_seconds if meta.duration_seconds is not None else probed["duration_seconds"],
                    width=meta.width if meta.width is not None else probed["width"],
                    height=meta.height if meta.height is not None else probed["height"],
                    frame_rate=meta.frame_rate if meta.frame_rate is not None else probed["frame_rate"],
                    video_codec=meta.video_codec if meta.video_codec is not None else probed["video_codec"],
                    audio_codec=meta.audio_codec if meta.audio_codec is not None else probed["audio_codec"],
                    stream_count=meta.stream_count if meta.stream_count is not None else probed["stream_count"],
                )

        # Post-validation: re-verify bounds after optional ffprobe enrichment.
        validate_video_dimensions(
            width=meta.width,
            height=meta.height,
            max_width=self._max_width,
            max_height=self._max_height,
            max_total_pixels=self._max_total_pixels,
        )
        validate_video_stream_count(meta.stream_count, max_streams=self._max_streams)
        validate_video_duration(meta.duration_seconds, max_duration_seconds=self._max_duration_seconds)
        return meta

"""Focused vertical-slice tests for controlled forensic video reception (BLOCO VÍDEO)."""

from __future__ import annotations

import base64
import hashlib
import json
import multiprocessing
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.media.domain.contracts import (  # noqa: E402
    AssetOrigin,
    CustodyAuditError,
    CustodyAuditRecord,
    ExtractionStatus,
    ExtractorMode,
    InvalidVideoError,
    StorageStatus,
    VideoFormat,
)
from app.media.domain.policies import detect_media_kind_by_magic  # noqa: E402
from app.media.infrastructure.adapters.audio_metadata_extractor import (  # noqa: E402
    ALLOWED_FFPROBE_PATHS,
    resolve_ffprobe_binary,
)
from app.media.infrastructure.adapters.ephemeral_blob_store import EphemeralLocalBlobStore  # noqa: E402
from app.media.infrastructure.adapters.video_metadata_extractor import (  # noqa: E402
    BoundedVideoMetadataExtractor,
)
from app.media.vertical_slice import (  # noqa: E402
    EPHEMERAL_STORAGE_BADGE,
    InMemoryMediaJobAdapter,
    MediaIngestHttpError,
    MediaVerticalSliceController,
    decode_media_base64,
)


class _RecordingAudit:
    def __init__(self, fail_on_event: str | None = None) -> None:
        self.events: list[CustodyAuditRecord] = []
        self.fail_on_event = fail_on_event

    def record(self, entry: CustodyAuditRecord) -> None:
        if self.fail_on_event and entry.event == self.fail_on_event:
            raise CustodyAuditError(
                f"Auditoria indisponível para {entry.event}.",
                code="AUDIT_LOG_FAILED",
            )
        self.events.append(entry)


class _CountingBlobStore(EphemeralLocalBlobStore):
    def __init__(self, base_dir: Path) -> None:
        super().__init__(base_dir)
        self.put_calls = 0

    def put(self, *, data: bytes, expected_sha256: str):
        self.put_calls += 1
        return super().put(data=data, expected_sha256=expected_sha256)


def _box(box_type: bytes, payload: bytes) -> bytes:
    return struct.pack(">I", len(payload) + 8) + box_type + payload


def _make_isobmff_video(
    *,
    brand: bytes = b"isom",
    width: int = 1280,
    height: int = 720,
    duration_seconds: float = 4.0,
    video_codec: bytes = b"avc1",
    audio_codec: bytes | None = b"mp4a",
    fps: float = 30.0,
    extra_tracks: int = 0,
) -> bytes:
    ftyp = _box(b"ftyp", brand + struct.pack(">I", 0) + brand)

    mvhd_ts = 1000
    mvhd_payload = bytearray(100)
    struct.pack_into(">II", mvhd_payload, 12, mvhd_ts, int(round(duration_seconds * mvhd_ts)))
    mvhd = _box(b"mvhd", bytes(mvhd_payload))

    def _video_trak() -> bytes:
        tkhd_payload = bytearray(84)
        struct.pack_into(">II", tkhd_payload, 76, width << 16, height << 16)
        tkhd = _box(b"tkhd", bytes(tkhd_payload))

        hdlr_payload = bytearray(24)
        hdlr_payload[8:12] = b"vide"
        hdlr = _box(b"hdlr", bytes(hdlr_payload))

        mdhd_ts = 90000
        mdhd_payload = bytearray(24)
        struct.pack_into(">II", mdhd_payload, 12, mdhd_ts, int(round(duration_seconds * mdhd_ts)))
        mdhd = _box(b"mdhd", bytes(mdhd_payload))

        sample_delta = max(1, int(round(mdhd_ts / fps)))
        stts = _box(b"stts", struct.pack(">IIII", 0, 1, int(round(duration_seconds * fps)), sample_delta))

        stsd_payload = bytearray(44)
        struct.pack_into(">I", stsd_payload, 4, 1)
        struct.pack_into(">I", stsd_payload, 8, 36)
        stsd_payload[12:16] = video_codec
        struct.pack_into(">HH", stsd_payload, 40, width, height)
        stsd = _box(b"stsd", bytes(stsd_payload))

        return _box(b"trak", tkhd + _box(b"mdia", mdhd + hdlr + _box(b"minf", _box(b"stbl", stsd + stts))))

    def _audio_trak(codec: bytes) -> bytes:
        hdlr_payload = bytearray(24)
        hdlr_payload[8:12] = b"soun"
        hdlr = _box(b"hdlr", bytes(hdlr_payload))
        stsd_payload = bytearray(24)
        struct.pack_into(">I", stsd_payload, 4, 1)
        struct.pack_into(">I", stsd_payload, 8, 16)
        stsd_payload[12:16] = codec
        stsd = _box(b"stsd", bytes(stsd_payload))
        return _box(b"trak", _box(b"mdia", hdlr + _box(b"minf", _box(b"stbl", stsd))))

    traks = [_video_trak()]
    if audio_codec is not None:
        traks.append(_audio_trak(audio_codec))
    for _ in range(extra_tracks):
        traks.append(_audio_trak(b"mp4a"))

    moov = _box(b"moov", mvhd + b"".join(traks))
    return ftyp + moov


def _ebml_vint_size(val: int) -> bytes:
    if val < 0x7F:
        return bytes([0x80 | val])
    if val < 0x3FFF:
        return struct.pack(">H", 0x4000 | val)
    return struct.pack(">I", 0x10000000 | val)


def _ebml_elem(elem_id: bytes, payload: bytes) -> bytes:
    return elem_id + _ebml_vint_size(len(payload)) + payload


def _make_ebml_video(
    *,
    doc_type: bytes = b"webm",
    width: int = 640,
    height: int = 360,
    duration_ms: float = 3000.0,
    video_codec_id: bytes = b"V_VP9",
    audio_codec_id: bytes | None = b"A_OPUS",
    fps: float = 30.0,
    extra_tracks: int = 0,
) -> bytes:
    ebml_hdr = _ebml_elem(b"\x1a\x45\xdf\xa3", _ebml_elem(b"\x42\x82", doc_type))
    info = _ebml_elem(
        b"\x15\x49\xa9\x66",
        _ebml_elem(b"\x2a\xd7\xb1", struct.pack(">I", 1_000_000))
        + _ebml_elem(b"\x44\x89", struct.pack(">d", duration_ms)),
    )
    def_dur_ns = int(round(1_000_000_000.0 / fps))
    video_entry = _ebml_elem(
        b"\xae",
        _ebml_elem(b"\x83", b"\x01")
        + _ebml_elem(b"\x86", video_codec_id)
        + _ebml_elem(b"\x23\xe3\x83", struct.pack(">I", def_dur_ns))
        + _ebml_elem(
            b"\xe0",
            _ebml_elem(b"\xb0", struct.pack(">H", width))
            + _ebml_elem(b"\xba", struct.pack(">H", height)),
        ),
    )
    track_entries = [video_entry]
    if audio_codec_id is not None:
        track_entries.append(
            _ebml_elem(
                b"\xae",
                _ebml_elem(b"\x83", b"\x02") + _ebml_elem(b"\x86", audio_codec_id),
            )
        )
    for _ in range(extra_tracks):
        track_entries.append(
            _ebml_elem(b"\xae", _ebml_elem(b"\x83", b"\x02") + _ebml_elem(b"\x86", b"A_OPUS"))
        )
    tracks = _ebml_elem(b"\x16\x54\xae\x6b", b"".join(track_entries))
    segment = _ebml_elem(b"\x18\x53\x80\x67", info + tracks)
    return ebml_hdr + segment


def _mp_video_worker(blob_dir_str: str, video_bytes: bytes, queue: multiprocessing.Queue) -> None:
    store = EphemeralLocalBlobStore(Path(blob_dir_str))
    controller = MediaVerticalSliceController(
        blob_store=store,
        video_extractor=BoundedVideoMetadataExtractor(enable_ffprobe=False),
    )
    audit = _RecordingAudit()
    jobs = InMemoryMediaJobAdapter()
    try:
        res = controller.ingest_video(
            filename="video-concorrente.mp4",
            video_bytes=video_bytes,
            asset_origin=AssetOrigin.ORIGINAL,
            classification_rank=1,
            actor="worker.video",
            audit_port=audit,
            job_port=jobs,
        )
        queue.put(
            {
                "ok": True,
                "assetId": res["assetId"],
                "jobId": res["jobId"],
                "deduplicated": res["deduplicated"],
            }
        )
    except BaseException as exc:  # pragma: no cover
        queue.put({"ok": False, "error": repr(exc)})


class MediaVideoVerticalSliceTests(unittest.TestCase):
    def test_ffprobe_allowlist_ignores_inherited_path(self) -> None:
        with mock.patch.dict(os.environ, {"PATH": "/tmp/malicious-bin"}, clear=False):
            resolved = resolve_ffprobe_binary()
            if resolved is not None:
                self.assertIn(resolved, ALLOWED_FFPROBE_PATHS)

    def test_valid_mp4_webm_mkv_mov_metadata_and_unconfigured_transcription_ocr(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            blob_store = _CountingBlobStore(Path(tmp))
            controller = MediaVerticalSliceController(
                blob_store=blob_store,
                video_extractor=BoundedVideoMetadataExtractor(enable_ffprobe=False),
            )
            audit = _RecordingAudit()
            jobs = InMemoryMediaJobAdapter()

            samples = [
                ("clip.mp4", _make_isobmff_video(brand=b"isom", width=1280, height=720, duration_seconds=4.0, video_codec=b"avc1", audio_codec=b"mp4a", fps=30.0), "MP4", "video/mp4", 4.0, 1280, 720, 30.0, "avc1", "mp4a", 2),
                ("captura.mov", _make_isobmff_video(brand=b"qt  ", width=1920, height=1080, duration_seconds=2.0, video_codec=b"hvc1", audio_codec=None, fps=25.0), "MOV", "video/quicktime", 2.0, 1920, 1080, 25.0, "hvc1", None, 1),
                ("stream.webm", _make_ebml_video(doc_type=b"webm", width=640, height=360, duration_ms=3000.0, video_codec_id=b"V_VP9", audio_codec_id=b"A_OPUS", fps=30.0), "WEBM", "video/webm", 3.0, 640, 360, 30.0, "vp9", "opus", 2),
                ("arquivo.mkv", _make_ebml_video(doc_type=b"matroska", width=854, height=480, duration_ms=5000.0, video_codec_id=b"V_MPEG4/ISO/AVC", audio_codec_id=b"A_AAC", fps=24.0), "MKV", "video/x-matroska", 5.0, 854, 480, 24.0, "h264", "aac", 2),
            ]

            for name, raw, fmt, mime, dur, w, h, fps, vcodec, acodec, streams in samples:
                out = controller.ingest_media(
                    filename=name,
                    media_bytes=raw,
                    asset_origin=AssetOrigin.ORIGINAL,
                    classification_rank=1,
                    actor="analyst.video",
                    audit_port=audit,
                    job_port=jobs,
                )
                self.assertEqual(out["mediaKind"], "VIDEO", name)
                self.assertEqual(out["storageStatus"], StorageStatus.EPHEMERAL.value)
                self.assertEqual(out["storageBadge"], EPHEMERAL_STORAGE_BADGE)
                self.assertEqual(out["extractorMode"], ExtractorMode.NONE.value)
                self.assertEqual(out["extractionStatus"], ExtractionStatus.NOT_CONFIGURED.value)
                self.assertEqual(out["transcriptionStatus"], ExtractionStatus.NOT_CONFIGURED.value)
                self.assertEqual(out["ocrStatus"], ExtractionStatus.NOT_CONFIGURED.value)
                self.assertEqual(out["errorCode"], "TRANSCRIPTION_ENGINE_NOT_CONFIGURED")
                self.assertEqual(out["segments"], [])
                self.assertEqual(out["jobStatus"], "unavailable")
                self.assertIsNotNone(out["finishedAt"])

                meta = out["videoMetadata"]
                self.assertIsNotNone(meta, name)
                self.assertEqual(meta["format"], fmt)
                self.assertEqual(meta["mimeType"], mime)
                self.assertAlmostEqual(meta["durationSeconds"], dur, delta=0.05)
                self.assertEqual(meta["width"], w)
                self.assertEqual(meta["height"], h)
                self.assertAlmostEqual(meta["frameRate"], fps, delta=0.05)
                self.assertEqual(meta["videoCodec"], vcodec)
                self.assertEqual(meta["audioCodec"], acodec)
                self.assertEqual(meta["streamCount"], streams)

                job_meta = jobs.get_job_meta(out["jobId"])
                asset_view = controller.get_asset(out["assetId"], job_port=jobs)
                self.assertIsNotNone(job_meta)
                self.assertIsNotNone(asset_view)
                self.assertEqual(asset_view["finishedAt"], job_meta["finishedAt"])

            # Verify M4A audio-only brand is still routed to 'audio', not 'VIDEO'
            m4a_stub = _box(b"ftyp", b"M4A " + struct.pack(">I", 0) + b"M4A ")
            self.assertEqual(detect_media_kind_by_magic(m4a_stub), "audio")

    def test_spoofed_bomb_duration_streams_and_malformed_rejected_before_writing_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            blob_store = _CountingBlobStore(Path(tmp))
            controller = MediaVerticalSliceController(
                blob_store=blob_store,
                max_video_bytes=4096,
                video_extractor=BoundedVideoMetadataExtractor(
                    max_input_bytes=4096,
                    max_width=1920,
                    max_height=1080,
                    max_total_pixels=1920 * 1080,
                    max_duration_seconds=60.0,
                    max_streams=4,
                    enable_ffprobe=False,
                ),
            )
            audit = _RecordingAudit()
            jobs = InMemoryMediaJobAdapter()

            # Spoofed text renamed .mp4
            spoofed_b64 = base64.b64encode(b"<html>fake video</html>").decode("ascii")
            with self.assertRaises(Exception) as spoof_ctx:
                decode_media_base64(spoofed_b64)
            self.assertEqual(getattr(spoof_ctx.exception, "code", None), "UNSUPPORTED_MEDIA_FORMAT")

            # Oversized (> 4096 bytes) -> 413 VIDEO_TOO_LARGE
            big_mp4 = _make_isobmff_video() + (b"\x00" * 4200)
            with self.assertRaises(MediaIngestHttpError) as size_ctx:
                controller.ingest_video(
                    filename="huge.mp4",
                    video_bytes=big_mp4,
                    actor="analyst.video",
                    audit_port=audit,
                    job_port=jobs,
                )
            self.assertEqual(size_ctx.exception.status_code, 413)
            self.assertEqual(size_ctx.exception.code, "VIDEO_TOO_LARGE")

            # Resolution bomb -> 422 VIDEO_BOMB_DETECTED
            bomb_mp4 = _make_isobmff_video(width=8192, height=4320)
            with self.assertRaises(MediaIngestHttpError) as bomb_ctx:
                controller.ingest_video(
                    filename="bomb.mp4",
                    video_bytes=bomb_mp4,
                    actor="analyst.video",
                    audit_port=audit,
                    job_port=jobs,
                )
            self.assertEqual(bomb_ctx.exception.status_code, 422)
            self.assertEqual(bomb_ctx.exception.code, "VIDEO_BOMB_DETECTED")

            # Duration ceiling -> 422 VIDEO_TOO_LONG
            long_webm = _make_ebml_video(duration_ms=120_000.0)
            with self.assertRaises(MediaIngestHttpError) as dur_ctx:
                controller.ingest_video(
                    filename="long.webm",
                    video_bytes=long_webm,
                    actor="analyst.video",
                    audit_port=audit,
                    job_port=jobs,
                )
            self.assertEqual(dur_ctx.exception.status_code, 422)
            self.assertEqual(dur_ctx.exception.code, "VIDEO_TOO_LONG")

            # Excessive stream count (> 4) -> 422 VIDEO_TOO_MANY_STREAMS
            many_streams = _make_isobmff_video(extra_tracks=4)  # 6 tracks total
            with self.assertRaises(MediaIngestHttpError) as str_ctx:
                controller.ingest_video(
                    filename="many.mp4",
                    video_bytes=many_streams,
                    actor="analyst.video",
                    audit_port=audit,
                    job_port=jobs,
                )
            self.assertEqual(str_ctx.exception.status_code, 422)
            self.assertEqual(str_ctx.exception.code, "VIDEO_TOO_MANY_STREAMS")

            # Truncated MP4 box -> 422 MALFORMED_VIDEO
            bad_mp4 = _box(b"ftyp", b"isom\x00\x00\x00\x00isom") + struct.pack(">I", 200) + b"moov\x00\x00"
            with self.assertRaises(MediaIngestHttpError) as bad_ctx:
                controller.ingest_video(
                    filename="trunc.mp4",
                    video_bytes=bad_mp4,
                    actor="analyst.video",
                    audit_port=audit,
                    job_port=jobs,
                )
            self.assertEqual(bad_ctx.exception.status_code, 422)
            self.assertEqual(bad_ctx.exception.code, "MALFORMED_VIDEO")

            # Truncated EBML body -> 422 MALFORMED_VIDEO
            bad_webm = _ebml_elem(b"\x1a\x45\xdf\xa3", _ebml_elem(b"\x42\x82", b"webm")) + b"\x18\x53\x80\x67\x40\xff\x00"
            with self.assertRaises(MediaIngestHttpError) as ebml_ctx:
                controller.ingest_video(
                    filename="trunc.webm",
                    video_bytes=bad_webm,
                    actor="analyst.video",
                    audit_port=audit,
                    job_port=jobs,
                )
            self.assertEqual(ebml_ctx.exception.status_code, 422)
            self.assertEqual(ebml_ctx.exception.code, "MALFORMED_VIDEO")

            self.assertEqual(blob_store.put_calls, 0)
            self.assertEqual(len(audit.events), 0)

    def test_audit_fail_closed_synthetic_exclusion_and_promotion_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            blob_store = _CountingBlobStore(Path(tmp))
            controller = MediaVerticalSliceController(
                blob_store=blob_store,
                video_extractor=BoundedVideoMetadataExtractor(enable_ffprobe=False),
            )
            jobs = InMemoryMediaJobAdapter()
            mp4 = _make_isobmff_video(width=640, height=360, duration_seconds=1.5)

            failing_audit = _RecordingAudit(fail_on_event="MEDIA_RECEIVED")
            with self.assertRaises(MediaIngestHttpError) as aud_ctx:
                controller.ingest_video(
                    filename="audit-fail.mp4",
                    video_bytes=mp4,
                    actor="analyst.video",
                    audit_port=failing_audit,
                    job_port=jobs,
                )
            self.assertEqual(aud_ctx.exception.status_code, 503)
            self.assertEqual(aud_ctx.exception.code, "AUDIT_LOG_FAILED")
            self.assertEqual(blob_store.put_calls, 0)

            ok_audit = _RecordingAudit()
            ingested = controller.ingest_video(
                filename="simulado.mp4",
                video_bytes=mp4,
                asset_origin=AssetOrigin.SYNTHETIC,
                classification_rank=1,
                actor="analyst.video",
                audit_port=ok_audit,
                job_port=jobs,
            )
            self.assertTrue(ingested["isSynthetic"])
            self.assertIn("FICTÍCIO", ingested["badges"])
            self.assertFalse(ingested["eligibleForOperationalSearch"])

            controller.record_human_validation(
                asset_id=ingested["assetId"],
                validator_actor="supervisor.video",
                note="Validado para teste forense de vídeo.",
            )
            with self.assertRaises(MediaIngestHttpError) as promo_ctx:
                controller.attempt_promotion(
                    asset_id=ingested["assetId"],
                    actor="analyst.video",
                    actor_authorized=True,
                    actor_max_rank=3,
                    human_validated=False,
                    audit_port=ok_audit,
                )
            self.assertEqual(promo_ctx.exception.status_code, 409)
            self.assertEqual(promo_ctx.exception.code, "PROMOTION_REQUIRES_PERSISTED_STORAGE")

    def test_cross_worker_dedup_and_corrupted_state_json_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mp4 = _make_isobmff_video(width=640, height=360, duration_seconds=2.0)
            ctx = multiprocessing.get_context("fork")
            queue: multiprocessing.Queue = ctx.Queue()
            p1 = ctx.Process(target=_mp_video_worker, args=(tmp, mp4, queue))
            p2 = ctx.Process(target=_mp_video_worker, args=(tmp, mp4, queue))
            p1.start()
            p2.start()
            p1.join(timeout=15)
            p2.join(timeout=15)
            self.assertEqual(p1.exitcode, 0)
            self.assertEqual(p2.exitcode, 0)
            r1 = queue.get(timeout=5)
            r2 = queue.get(timeout=5)
            self.assertTrue(r1["ok"], r1)
            self.assertTrue(r2["ok"], r2)
            self.assertEqual(r1["assetId"], r2["assetId"])
            self.assertEqual(r1["jobId"], r2["jobId"])
            self.assertEqual(sorted([r1["deduplicated"], r2["deduplicated"]]), [False, True])

            store = EphemeralLocalBlobStore(Path(tmp))
            controller = MediaVerticalSliceController(
                blob_store=store,
                video_extractor=BoundedVideoMetadataExtractor(enable_ffprobe=False),
            )
            controller.record_human_validation(
                asset_id=r1["assetId"],
                validator_actor="reviewer.video",
                note="Verificação concluída.",
            )
            state_path = Path(tmp) / ".locks" / "state.json"
            bak_path = Path(tmp) / ".locks" / "state.json.bak"
            self.assertTrue(state_path.exists())
            self.assertTrue(bak_path.exists())
            state_path.write_text("{corrupt-video-state", encoding="utf-8")

            reloaded = MediaVerticalSliceController(
                blob_store=EphemeralLocalBlobStore(Path(tmp)),
                video_extractor=BoundedVideoMetadataExtractor(enable_ffprobe=False),
            )
            recovered = reloaded.get_asset(r1["assetId"], job_port=InMemoryMediaJobAdapter())
            self.assertIsNotNone(recovered)
            self.assertEqual(recovered["mediaKind"], "VIDEO")
            repaired = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertIn(r1["assetId"], repaired["byAssetId"])
            self.assertIn(r1["assetId"], repaired["humanValidations"])

    def test_video_extractor_sha_mismatch_rejected(self) -> None:
        mp4 = _make_isobmff_video()
        extractor = BoundedVideoMetadataExtractor(enable_ffprobe=False)
        with self.assertRaises(InvalidVideoError) as ctx:
            extractor.inspect_video(
                asset_id="asset-0000000000000005",
                video_bytes=mp4,
                expected_sha256="0" * 64,
            )
        self.assertEqual(ctx.exception.code, "SHA256_MISMATCH")

    def test_native_limits_block_before_ffprobe_spawn(self) -> None:
        extractor = BoundedVideoMetadataExtractor(
            max_width=1920,
            max_height=1080,
            max_total_pixels=1920 * 1080,
            max_duration_seconds=60.0,
            enable_ffprobe=True,
        )
        # Strip stts / DefaultDuration so frame_rate is None (ffprobe WOULD run without the pre-gate).
        bomb_mp4 = _make_isobmff_video(width=4096, height=2160, duration_seconds=2.0, audio_codec=None).replace(b"stts", b"free", 1)
        long_webm = _make_ebml_video(width=640, height=360, duration_ms=120_000.0, audio_codec_id=None).replace(b"\x23\xe3\x83", b"\x20\x40\x40", 1)

        with mock.patch(
            "backend.app.media.infrastructure.adapters.video_metadata_extractor._probe_video_with_ffprobe"
        ) as mock_probe:
            with self.assertRaises(InvalidVideoError) as bomb_ctx:
                extractor.inspect_video(
                    asset_id="asset-pre-gate-bomb",
                    video_bytes=bomb_mp4,
                    expected_sha256=hashlib.sha256(bomb_mp4).hexdigest(),
                )
            self.assertEqual(bomb_ctx.exception.code, "VIDEO_BOMB_DETECTED")
            mock_probe.assert_not_called()

            with self.assertRaises(InvalidVideoError) as dur_ctx:
                extractor.inspect_video(
                    asset_id="asset-pre-gate-dur",
                    video_bytes=long_webm,
                    expected_sha256=hashlib.sha256(long_webm).hexdigest(),
                )
            self.assertEqual(dur_ctx.exception.code, "VIDEO_TOO_LONG")
            mock_probe.assert_not_called()

    def test_64bit_extended_box_size_overflow_rejected(self) -> None:
        ftyp = _box(b"ftyp", b"isom" + struct.pack(">I", 0) + b"isom")
        huge_size = (1 << 60) + 12345
        overflow_box = struct.pack(">I", 1) + b"moov" + struct.pack(">Q", huge_size)
        raw = ftyp + overflow_box
        extractor = BoundedVideoMetadataExtractor(enable_ffprobe=False)
        with self.assertRaises(InvalidVideoError) as ctx:
            extractor.inspect_video(
                asset_id="asset-64bit-overflow",
                video_bytes=raw,
                expected_sha256=hashlib.sha256(raw).hexdigest(),
            )
        self.assertEqual(ctx.exception.code, "MALFORMED_VIDEO")


if __name__ == "__main__":
    unittest.main()

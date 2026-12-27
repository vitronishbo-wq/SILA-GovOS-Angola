"""Focused vertical-slice tests for controlled forensic audio reception (BLOCO ÁUDIO)."""

from __future__ import annotations

import base64
import hashlib
import json
import multiprocessing
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.media.domain.contracts import (  # noqa: E402
    AssetOrigin,
    AudioFormat,
    CustodyAuditError,
    CustodyAuditRecord,
    ExtractionStatus,
    ExtractorMode,
    InvalidAudioError,
    MediaDomainError,
    StorageStatus,
    TranscriptionResult,
    TranscriptionSegment,
)
from app.media.domain.policies import validate_transcription_result  # noqa: E402
from app.media.infrastructure.adapters.audio_metadata_extractor import (  # noqa: E402
    BoundedAudioMetadataExtractor,
)
from app.media.infrastructure.adapters.ephemeral_blob_store import EphemeralLocalBlobStore  # noqa: E402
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


def _make_wav_bytes(
    *,
    sample_rate: int = 44100,
    channels: int = 2,
    bits_per_sample: int = 16,
    duration_seconds: float = 0.5,
) -> bytes:
    """Build a valid PCM WAV buffer with exact duration."""
    block_align = channels * (bits_per_sample // 8)
    byte_rate = sample_rate * block_align
    num_samples = int(round(sample_rate * duration_seconds))
    pcm_size = num_samples * block_align
    fmt_chunk = b"fmt " + struct.pack(
        "<IHHIIHH", 16, 1, channels, sample_rate, byte_rate, block_align, bits_per_sample
    )
    data_chunk = b"data" + struct.pack("<I", pcm_size) + (b"\x00" * pcm_size)
    body = b"WAVE" + fmt_chunk + data_chunk
    return b"RIFF" + struct.pack("<I", len(body)) + body


def _make_mp3_bytes(*, frames: int = 8) -> bytes:
    """Build a minimal MPEG1 Layer III 128kbps 44100Hz stereo frame sequence."""
    # 0xFF 0xFB 0x90 0x00 => MPEG1, Layer III, 128 kbps, 44100 Hz, padding=0, stereo
    frame_size = 417
    header = bytes([0xFF, 0xFB, 0x90, 0x00])
    frame = header + (b"\x00" * (frame_size - 4))
    return frame * frames


def _make_flac_bytes(
    *,
    sample_rate: int = 44100,
    channels: int = 2,
    bits_per_sample: int = 16,
    total_samples: int = 88200,
) -> bytes:
    """Build a minimal valid FLAC container with STREAMINFO metadata block."""
    block_header = bytes([0x80, 0x00, 0x00, 0x22])  # last=1, type=0 (STREAMINFO), len=34
    packed = (
        ((sample_rate & 0xFFFFF) << 44)
        | (((channels - 1) & 0x07) << 41)
        | (((bits_per_sample - 1) & 0x1F) << 36)
        | (total_samples & 0xFFFFFFFFF)
    )
    streaminfo = (
        struct.pack(">HH", 4096, 4096)
        + (b"\x00" * 6)
        + packed.to_bytes(8, "big")
        + (b"\x00" * 16)
    )
    return b"fLaC" + block_header + streaminfo


def _make_ogg_vorbis_bytes(
    *,
    sample_rate: int = 48000,
    channels: int = 2,
    nominal_bitrate: int = 128000,
    granule_pos: int = 96000,
) -> bytes:
    """Build a minimal two-page OGG Vorbis container (BOS identification + EOS granule)."""
    vorbis_id = (
        b"\x01vorbis"
        + struct.pack("<IBIi", 0, channels, sample_rate, 0)
        + struct.pack("<iiBB", nominal_bitrate, 0, 0xB8, 0x01)
    )
    page1 = (
        b"OggS"
        + struct.pack("<BBQIIIB", 0, 0x02, 0, 1, 0, 0, 1)
        + bytes([len(vorbis_id)])
        + vorbis_id
    )
    dummy = b"\x00\x00\x00\x00"
    page2 = (
        b"OggS"
        + struct.pack("<BBQIIIB", 0, 0x04, granule_pos, 1, 1, 0, 1)
        + bytes([len(dummy)])
        + dummy
    )
    return page1 + page2


def _make_m4a_bytes(
    *,
    timescale: int = 44100,
    duration_units: int = 110250,
    channels: int = 2,
) -> bytes:
    """Build a minimal valid M4A container with ftyp + moov(mvhd + trak/mdia/mdhd + minf/stbl/stsd)."""
    def _box(box_type: bytes, payload: bytes) -> bytes:
        return struct.pack(">I", len(payload) + 8) + box_type + payload

    ftyp = _box(b"ftyp", b"M4A " + struct.pack(">I", 0) + b"M4A ")
    # mvhd v0 (100 bytes payload, timescale at +12, duration at +16)
    mvhd_payload = bytearray(100)
    struct.pack_into(">II", mvhd_payload, 12, timescale, duration_units)
    mvhd = _box(b"mvhd", bytes(mvhd_payload))

    # mdhd v0 (24 bytes payload, timescale at +12, duration at +16)
    mdhd_payload = bytearray(24)
    struct.pack_into(">II", mdhd_payload, 12, timescale, duration_units)
    mdhd = _box(b"mdhd", bytes(mdhd_payload))

    # stsd v0: 4B ver/flags + 4B count=1 + 36B mp4a AudioSampleEntry
    # offset inside stsd payload: entry_type at +12..16, channels at +32..34, sample_rate (16.16) at +40..44
    stsd_payload = bytearray(44)
    struct.pack_into(">I", stsd_payload, 4, 1)  # entry count
    struct.pack_into(">I", stsd_payload, 8, 36)  # mp4a entry size
    stsd_payload[12:16] = b"mp4a"
    struct.pack_into(">H", stsd_payload, 32, channels)
    struct.pack_into(">I", stsd_payload, 40, timescale << 16)
    stsd = _box(b"stsd", bytes(stsd_payload))

    stbl = _box(b"stbl", stsd)
    minf = _box(b"minf", stbl)
    mdia = _box(b"mdia", mdhd + minf)
    trak = _box(b"trak", mdia)
    moov = _box(b"moov", mvhd + trak)
    return ftyp + moov


def _mp_audio_worker(blob_dir_str: str, audio_bytes: bytes, queue: multiprocessing.Queue) -> None:
    store = EphemeralLocalBlobStore(Path(blob_dir_str))
    controller = MediaVerticalSliceController(
        blob_store=store,
        audio_extractor=BoundedAudioMetadataExtractor(enable_ffprobe=False),
    )
    audit = _RecordingAudit()
    jobs = InMemoryMediaJobAdapter()
    try:
        res = controller.ingest_audio(
            filename="escuta-concorrente.wav",
            audio_bytes=audio_bytes,
            asset_origin=AssetOrigin.ORIGINAL,
            classification_rank=1,
            actor="worker.audio",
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


class MediaAudioVerticalSliceTests(unittest.TestCase):
    def test_valid_wav_mp3_flac_ogg_m4a_metadata_and_unconfigured_transcription(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            blob_store = _CountingBlobStore(Path(tmp))
            controller = MediaVerticalSliceController(
                blob_store=blob_store,
                audio_extractor=BoundedAudioMetadataExtractor(enable_ffprobe=False),
            )
            audit = _RecordingAudit()
            jobs = InMemoryMediaJobAdapter()

            samples = [
                ("gravacao.wav", _make_wav_bytes(sample_rate=44100, channels=2, duration_seconds=0.5), "WAV", "audio/wav", 0.5, 44100, 2, "pcm_s16le"),
                ("chamada.mp3", _make_mp3_bytes(frames=8), "MP3", "audio/mpeg", 0.208, 44100, 2, "mp3"),
                ("registo.flac", _make_flac_bytes(sample_rate=44100, channels=2, total_samples=88200), "FLAC", "audio/flac", 2.0, 44100, 2, "flac"),
                ("nota.ogg", _make_ogg_vorbis_bytes(sample_rate=48000, channels=2, nominal_bitrate=128000, granule_pos=96000), "OGG", "audio/ogg", 2.0, 48000, 2, "vorbis"),
                ("audio.m4a", _make_m4a_bytes(timescale=44100, duration_units=110250, channels=2), "M4A", "audio/mp4", 2.5, 44100, 2, "mp4a"),
            ]

            for name, raw, fmt, mime, expected_dur, sr, ch, codec in samples:
                out = controller.ingest_media(
                    filename=name,
                    media_bytes=raw,
                    asset_origin=AssetOrigin.ORIGINAL,
                    classification_rank=1,
                    actor="analyst.audio",
                    audit_port=audit,
                    job_port=jobs,
                )
                self.assertEqual(out["mediaKind"], "audio", name)
                self.assertEqual(out["storageStatus"], StorageStatus.EPHEMERAL.value)
                self.assertEqual(out["storageBadge"], EPHEMERAL_STORAGE_BADGE)
                self.assertEqual(out["extractorMode"], ExtractorMode.NONE.value)
                self.assertEqual(out["extractionStatus"], ExtractionStatus.NOT_CONFIGURED.value)
                self.assertEqual(out["transcriptionStatus"], ExtractionStatus.NOT_CONFIGURED.value)
                self.assertEqual(out["errorCode"], "TRANSCRIPTION_ENGINE_NOT_CONFIGURED")
                self.assertEqual(out["segments"], [])
                self.assertEqual(out["jobStatus"], "unavailable")
                self.assertIsNotNone(out["finishedAt"])

                meta = out["audioMetadata"]
                self.assertIsNotNone(meta, name)
                self.assertEqual(meta["format"], fmt)
                self.assertEqual(meta["mimeType"], mime)
                self.assertAlmostEqual(meta["durationSeconds"], expected_dur, delta=0.05)
                self.assertEqual(meta["sampleRateHz"], sr)
                self.assertEqual(meta["channels"], ch)
                self.assertEqual(meta["codec"], codec)

                job_meta = jobs.get_job_meta(out["jobId"])
                asset_view = controller.get_asset(out["assetId"], job_port=jobs)
                self.assertIsNotNone(job_meta)
                self.assertIsNotNone(asset_view)
                self.assertEqual(asset_view["finishedAt"], job_meta["finishedAt"])

    def test_spoofed_mime_oversized_duration_and_malformed_rejected_before_writing_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            blob_store = _CountingBlobStore(Path(tmp))
            controller = MediaVerticalSliceController(
                blob_store=blob_store,
                max_audio_bytes=4096,
                audio_extractor=BoundedAudioMetadataExtractor(
                    max_input_bytes=4096,
                    max_duration_seconds=1.0,
                    enable_ffprobe=False,
                ),
            )
            audit = _RecordingAudit()
            jobs = InMemoryMediaJobAdapter()

            # Spoofed text/HTML renamed as .wav -> 415 UNSUPPORTED_MEDIA_FORMAT
            spoofed_b64 = base64.b64encode(b"<html>fake audio payload</html>").decode("ascii")
            with self.assertRaises(Exception) as spoof_ctx:
                decode_media_base64(spoofed_b64)
            self.assertEqual(getattr(spoof_ctx.exception, "code", None), "UNSUPPORTED_MEDIA_FORMAT")

            # Oversized payload (> 4096 bytes) -> 413 AUDIO_TOO_LARGE
            big_wav = _make_wav_bytes(sample_rate=8000, channels=1, bits_per_sample=8, duration_seconds=0.6)
            self.assertGreater(len(big_wav), 4096)
            with self.assertRaises(MediaIngestHttpError) as size_ctx:
                controller.ingest_audio(
                    filename="huge.wav",
                    audio_bytes=big_wav,
                    actor="analyst.audio",
                    audit_port=audit,
                    job_port=jobs,
                )
            self.assertEqual(size_ctx.exception.status_code, 413)
            self.assertEqual(size_ctx.exception.code, "AUDIO_TOO_LARGE")

            # Duration exceeding max_duration_seconds=1.0 -> 422 AUDIO_TOO_LONG
            long_flac = _make_flac_bytes(sample_rate=44100, channels=2, total_samples=88200)  # 2.0s
            with self.assertRaises(MediaIngestHttpError) as dur_ctx:
                controller.ingest_audio(
                    filename="long.flac",
                    audio_bytes=long_flac,
                    actor="analyst.audio",
                    audit_port=audit,
                    job_port=jobs,
                )
            self.assertEqual(dur_ctx.exception.status_code, 422)
            self.assertEqual(dur_ctx.exception.code, "AUDIO_TOO_LONG")

            # Malformed truncated WAV header -> 422 MALFORMED_AUDIO
            bad_wav = b"RIFF\x24\x00\x00\x00WAVEfmt "
            with self.assertRaises(MediaIngestHttpError) as bad_ctx:
                controller.ingest_audio(
                    filename="truncated.wav",
                    audio_bytes=bad_wav,
                    actor="analyst.audio",
                    audit_port=audit,
                    job_port=jobs,
                )
            self.assertEqual(bad_ctx.exception.status_code, 422)
            self.assertEqual(bad_ctx.exception.code, "MALFORMED_AUDIO")

            # Malformed ID3v2 tag claiming more bytes than present -> 422 MALFORMED_AUDIO
            bad_mp3 = b"ID3\x03\x00\x00\x00\x01\x00\x00" + b"\x00" * 16
            with self.assertRaises(MediaIngestHttpError) as mp3_ctx:
                controller.ingest_audio(
                    filename="bad-id3.mp3",
                    audio_bytes=bad_mp3,
                    actor="analyst.audio",
                    audit_port=audit,
                    job_port=jobs,
                )
            self.assertEqual(mp3_ctx.exception.status_code, 422)
            self.assertEqual(mp3_ctx.exception.code, "MALFORMED_AUDIO")

            # Zero bytes written & zero audit events emitted for all rejected inputs
            self.assertEqual(blob_store.put_calls, 0)
            self.assertEqual(len(audit.events), 0)

    def test_audit_fail_closed_synthetic_exclusion_and_promotion_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            blob_store = _CountingBlobStore(Path(tmp))
            controller = MediaVerticalSliceController(
                blob_store=blob_store,
                audio_extractor=BoundedAudioMetadataExtractor(enable_ffprobe=False),
            )
            jobs = InMemoryMediaJobAdapter()
            wav = _make_wav_bytes(sample_rate=8000, channels=1, duration_seconds=0.1)

            # Fail-closed MEDIA_RECEIVED -> 503 AUDIT_LOG_FAILED, 0 bytes written
            failing_audit = _RecordingAudit(fail_on_event="MEDIA_RECEIVED")
            with self.assertRaises(MediaIngestHttpError) as aud_ctx:
                controller.ingest_audio(
                    filename="audit-fail.wav",
                    audio_bytes=wav,
                    actor="analyst.audio",
                    audit_port=failing_audit,
                    job_port=jobs,
                )
            self.assertEqual(aud_ctx.exception.status_code, 503)
            self.assertEqual(aud_ctx.exception.code, "AUDIT_LOG_FAILED")
            self.assertEqual(blob_store.put_calls, 0)

            # SYNTHETIC audio excluded from operational search + promotion blocked 409
            ok_audit = _RecordingAudit()
            ingested = controller.ingest_audio(
                filename="simulado.wav",
                audio_bytes=wav,
                asset_origin=AssetOrigin.SYNTHETIC,
                classification_rank=1,
                actor="analyst.audio",
                audit_port=ok_audit,
                job_port=jobs,
            )
            self.assertTrue(ingested["isSynthetic"])
            self.assertIn("FICTÍCIO", ingested["badges"])
            self.assertFalse(ingested["eligibleForOperationalSearch"])

            controller.record_human_validation(
                asset_id=ingested["assetId"],
                validator_actor="supervisor.audio",
                note="Validado para teste forense de áudio.",
            )
            with self.assertRaises(MediaIngestHttpError) as promo_ctx:
                controller.attempt_promotion(
                    asset_id=ingested["assetId"],
                    actor="analyst.audio",
                    actor_authorized=True,
                    actor_max_rank=3,
                    human_validated=False,
                    audit_port=ok_audit,
                )
            self.assertEqual(promo_ctx.exception.status_code, 409)
            self.assertEqual(promo_ctx.exception.code, "PROMOTION_REQUIRES_PERSISTED_STORAGE")

    def test_cross_worker_dedup_and_corrupted_state_json_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wav = _make_wav_bytes(sample_rate=16000, channels=1, duration_seconds=0.2)
            ctx = multiprocessing.get_context("fork")
            queue: multiprocessing.Queue = ctx.Queue()
            p1 = ctx.Process(target=_mp_audio_worker, args=(tmp, wav, queue))
            p2 = ctx.Process(target=_mp_audio_worker, args=(tmp, wav, queue))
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
                audio_extractor=BoundedAudioMetadataExtractor(enable_ffprobe=False),
            )
            controller.record_human_validation(
                asset_id=r1["assetId"],
                validator_actor="reviewer.audio",
                note="Verificação concluída.",
            )
            state_path = Path(tmp) / ".locks" / "state.json"
            bak_path = Path(tmp) / ".locks" / "state.json.bak"
            self.assertTrue(state_path.exists())
            self.assertTrue(bak_path.exists())
            state_path.write_text("{corrupt-audio-state", encoding="utf-8")

            reloaded = MediaVerticalSliceController(
                blob_store=EphemeralLocalBlobStore(Path(tmp)),
                audio_extractor=BoundedAudioMetadataExtractor(enable_ffprobe=False),
            )
            recovered = reloaded.get_asset(r1["assetId"], job_port=InMemoryMediaJobAdapter())
            self.assertIsNotNone(recovered)
            self.assertEqual(recovered["mediaKind"], "audio")
            repaired = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertIn(r1["assetId"], repaired["byAssetId"])
            self.assertIn(r1["assetId"], repaired["humanValidations"])

    def test_validate_transcription_result_rejects_fabricated_segments(self) -> None:
        fake = TranscriptionResult(
            source_asset_id="asset-0000000000000001",
            source_sha256="a" * 64,
            extractor_mode=ExtractorMode.NONE,
            extraction_status=ExtractionStatus.NOT_CONFIGURED,
            extractor_name="fake",
            extractor_version="0",
            segments=(
                TranscriptionSegment(
                    start_seconds=0.0,
                    end_seconds=1.5,
                    speaker_label="Locutor 1",
                    text="Texto inventado",
                    confidence=0.99,
                ),
            ),
            processed_at=None,
        )
        with self.assertRaises(MediaDomainError):
            validate_transcription_result(fake)

    def test_ffprobe_enrichment_path_safe_when_enabled(self) -> None:
        wav = _make_wav_bytes(sample_rate=16000, channels=1, duration_seconds=0.1)
        extractor = BoundedAudioMetadataExtractor(enable_ffprobe=True, timeout_seconds=5.0)
        meta = extractor.inspect_audio(
            asset_id="asset-0000000000000002",
            audio_bytes=wav,
            expected_sha256=hashlib.sha256(wav).hexdigest(),
        )
        self.assertEqual(meta.format, AudioFormat.WAV)
        self.assertEqual(meta.sample_rate_hz, 16000)
        self.assertEqual(meta.channels, 1)

    def test_audio_domain_rejects_direct_validation_bad_sha(self) -> None:
        wav = _make_wav_bytes(sample_rate=16000, channels=1, duration_seconds=0.1)
        extractor = BoundedAudioMetadataExtractor(enable_ffprobe=False)
        with self.assertRaises(InvalidAudioError) as ctx:
            extractor.inspect_audio(
                asset_id="asset-0000000000000003",
                audio_bytes=wav,
                expected_sha256="0" * 64,
            )
        self.assertEqual(ctx.exception.code, "SHA256_MISMATCH")

    def test_mp3_invalid_frame_rejected_via_subprocess_safe(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import hashlib, sys; sys.path.insert(0, 'backend'); "
                    "from app.media.domain.contracts import InvalidAudioError; "
                    "from app.media.infrastructure.adapters.audio_metadata_extractor import BoundedAudioMetadataExtractor; "
                    "data = b'ID3\\x03\\x00\\x00\\x00\\x00\\x00\\x00' + b'\\x00' * 32; "
                    "ext = BoundedAudioMetadataExtractor(enable_ffprobe=False); "
                    "ok = False\n"
                    "try:\n"
                    "    ext.inspect_audio(asset_id='asset-0000000000000004', audio_bytes=data, expected_sha256=hashlib.sha256(data).hexdigest())\n"
                    "except InvalidAudioError as e:\n"
                    "    ok = (e.code == 'MALFORMED_AUDIO')\n"
                    "assert ok"
                ),
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()

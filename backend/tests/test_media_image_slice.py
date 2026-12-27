"""Focused vertical-slice tests for controlled forensic image reception (BLOCO IMAGENS)."""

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
import zlib
from pathlib import Path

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
    ImageFormat,
    InvalidImageError,
    StorageStatus,
)
from app.media.infrastructure.adapters.ephemeral_blob_store import EphemeralLocalBlobStore  # noqa: E402
from app.media.infrastructure.adapters.image_metadata_extractor import (  # noqa: E402
    BoundedImageMetadataExtractor,
    apply_resource_limits,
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


def _make_tiff_bytes(
    *,
    pages: list[tuple[int, int]],
    exif_tags: list[tuple[int, str]] | None = None,
    big_endian: bool = False,
) -> bytes:
    """Build a minimal valid single- or multi-page TIFF with optional ASCII EXIF tags on page 1."""
    endian = ">" if big_endian else "<"
    header = (b"MM\x00\x2a" if big_endian else b"II\x2a\x00") + struct.pack(f"{endian}I", 8)
    buf = bytearray(header)
    ifd_offsets_pos: list[int] = []

    for idx, (width, height) in enumerate(pages):
        entries: list[tuple[int, int, int, bytes]] = [
            # ImageWidth (256), LONG (4)
            (256, 4, 1, struct.pack(f"{endian}I", width)),
            # ImageLength (257), LONG (4)
            (257, 4, 1, struct.pack(f"{endian}I", height)),
            # PhotometricInterpretation (262), SHORT (3), RGB=2
            (262, 3, 1, struct.pack(f"{endian}H", 2) + b"\x00\x00"),
            # SamplesPerPixel (277), SHORT (3), 3
            (277, 3, 1, struct.pack(f"{endian}H", 3) + b"\x00\x00"),
        ]
        extra_blobs: list[tuple[int, bytes]] = []
        if idx == 0 and exif_tags:
            for tag_id, text_val in exif_tags:
                raw = text_val.encode("utf-8", errors="ignore") + b"\x00"
                if len(raw) <= 4:
                    entries.append((tag_id, 2, len(raw), raw.ljust(4, b"\x00")))
                else:
                    extra_blobs.append((len(entries), raw))
                    entries.append((tag_id, 2, len(raw), b"\x00\x00\x00\x00"))
        entries.sort(key=lambda e: e[0])

        # Backfill next-IFD pointer from previous page.
        ifd_start = len(buf)
        if ifd_offsets_pos:
            struct.pack_into(f"{endian}I", buf, ifd_offsets_pos[-1], ifd_start)

        buf.extend(struct.pack(f"{endian}H", len(entries)))
        entry_positions: dict[int, int] = {}
        for pos_idx, (tag, ftype, count, val_bytes) in enumerate(entries):
            entry_positions[tag] = len(buf)
            buf.extend(struct.pack(f"{endian}HHI", tag, ftype, count))
            buf.extend(val_bytes)

        next_ifd_pos = len(buf)
        buf.extend(struct.pack(f"{endian}I", 0))
        ifd_offsets_pos.append(next_ifd_pos)

        # Write out-of-line ASCII strings and patch their offsets.
        if idx == 0 and exif_tags:
            for tag_id, text_val in exif_tags:
                raw = text_val.encode("utf-8", errors="ignore") + b"\x00"
                if len(raw) > 4:
                    data_off = len(buf)
                    buf.extend(raw)
                    # Find entry position by tag_id
                    struct.pack_into(f"{endian}I", buf, entry_positions[tag_id] + 8, data_off)

    return bytes(buf)


def _make_jpeg_bytes(width: int = 320, height: int = 240, *, exif_make: str | None = None) -> bytes:
    """Build a minimal valid JPEG header with SOF0 and optional APP1 Exif block."""
    buf = bytearray(b"\xff\xd8")
    if exif_make is not None:
        tiff_exif = _make_tiff_bytes(pages=[(width, height)], exif_tags=[(271, exif_make)])
        app1_payload = b"Exif\x00\x00" + tiff_exif
        buf.extend(b"\xff\xe1" + struct.pack(">H", len(app1_payload) + 2) + app1_payload)
    # SOF0: precision=8, height, width, components=3 (RGB), 3 component specs
    sof_body = struct.pack(">BHHB", 8, height, width, 3) + b"\x01\x11\x00\x02\x11\x01\x03\x11\x01"
    buf.extend(b"\xff\xc0" + struct.pack(">H", len(sof_body) + 2) + sof_body)
    buf.extend(b"\xff\xda\x00\x08\x01\x01\x00\x00?\x00\xff\xd9")
    return bytes(buf)


def _make_png_bytes(
    width: int = 64,
    height: int = 48,
    color_type: int = 2,
    *,
    exif_model: str | None = None,
) -> bytes:
    """Build a minimal valid PNG header with optional eXIf chunk."""
    def _chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, color_type, 0, 0, 0)
    parts = [b"\x89PNG\r\n\x1a\n", _chunk(b"IHDR", ihdr)]
    if exif_model is not None:
        tiff_exif = _make_tiff_bytes(pages=[(width, height)], exif_tags=[(272, exif_model)])
        parts.append(_chunk(b"eXIf", tiff_exif))
    parts.append(_chunk(b"IEND", b""))
    return b"".join(parts)


def _make_webp_vp8x_bytes(width: int = 120, height: int = 90, *, exif_artist: str | None = None) -> bytes:
    """Build a minimal valid WEBP VP8X container with optional EXIF chunk."""
    flags = 0x10 | (0x08 if exif_artist is not None else 0x00)  # alpha + exif
    w_m1 = (width - 1).to_bytes(3, "little")
    h_m1 = (height - 1).to_bytes(3, "little")
    vp8x_payload = struct.pack("<I", flags) + w_m1 + h_m1
    body = bytearray(b"WEBP")
    body.extend(b"VP8X" + struct.pack("<I", len(vp8x_payload)) + vp8x_payload)
    if exif_artist is not None:
        tiff_exif = _make_tiff_bytes(pages=[(width, height)], exif_tags=[(315, exif_artist)])
        body.extend(b"EXIF" + struct.pack("<I", len(tiff_exif)) + tiff_exif)
        if len(tiff_exif) % 2 == 1:
            body.append(0)
    return b"RIFF" + struct.pack("<I", len(body)) + bytes(body)


def _mp_ingest_worker(blob_dir_str: str, image_bytes: bytes, queue: multiprocessing.Queue) -> None:
    store = EphemeralLocalBlobStore(Path(blob_dir_str))
    controller = MediaVerticalSliceController(blob_store=store)
    audit = _RecordingAudit()
    jobs = InMemoryMediaJobAdapter()
    try:
        res = controller.ingest_image(
            filename="evidencia-concorrente.png",
            image_bytes=image_bytes,
            asset_origin=AssetOrigin.ORIGINAL,
            classification_rank=1,
            actor="worker.proc",
            audit_port=audit,
            job_port=jobs,
        )
        queue.put({"ok": True, "assetId": res["assetId"], "jobId": res["jobId"], "deduplicated": res["deduplicated"]})
    except BaseException as exc:  # pragma: no cover - surfaced in test assertion
        queue.put({"ok": False, "error": repr(exc)})


class MediaImageVerticalSliceTests(unittest.TestCase):
    def test_valid_jpeg_png_webp_tiff_metadata_and_sanitized_exif(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            blob_store = _CountingBlobStore(Path(tmp))
            controller = MediaVerticalSliceController(blob_store=blob_store)
            audit = _RecordingAudit()
            jobs = InMemoryMediaJobAdapter()

            samples = [
                (
                    "foto.jpg",
                    _make_jpeg_bytes(320, 240, exif_make="<script>alert(1)</script>Canon\x07"),
                    "JPEG",
                    "image/jpeg",
                    320,
                    240,
                    "RGB",
                    1,
                    "Make",
                ),
                (
                    "captura.png",
                    _make_png_bytes(64, 48, 6, exif_model="Scanner-X\n\r"),
                    "PNG",
                    "image/png",
                    64,
                    48,
                    "RGBA",
                    1,
                    "Model",
                ),
                (
                    "web.webp",
                    _make_webp_vp8x_bytes(120, 90, exif_artist="Operador SINSE"),
                    "WEBP",
                    "image/webp",
                    120,
                    90,
                    "RGBA",
                    1,
                    "Artist",
                ),
                (
                    "processo.tif",
                    _make_tiff_bytes(pages=[(200, 150), (200, 150), (180, 120)], big_endian=True),
                    "TIFF",
                    "image/tiff",
                    200,
                    150,
                    "RGB",
                    3,
                    None,
                ),
            ]

            for name, raw, fmt, mime, w, h, color, pages, exif_key in samples:
                out = controller.ingest_media(
                    filename=name,
                    media_bytes=raw,
                    asset_origin=AssetOrigin.ORIGINAL,
                    classification_rank=1,
                    actor="analyst.one",
                    audit_port=audit,
                    job_port=jobs,
                )
                self.assertEqual(out["mediaKind"], "IMAGE")
                self.assertEqual(out["storageStatus"], StorageStatus.EPHEMERAL.value)
                self.assertEqual(out["storageBadge"], EPHEMERAL_STORAGE_BADGE)
                self.assertEqual(out["extractorMode"], ExtractorMode.NONE.value)
                self.assertEqual(out["extractionStatus"], ExtractionStatus.NOT_CONFIGURED.value)
                self.assertEqual(out["ocrStatus"], ExtractionStatus.NOT_CONFIGURED.value)
                self.assertEqual(out["errorCode"], "OCR_ENGINE_NOT_CONFIGURED")
                self.assertEqual(out["jobStatus"], "unavailable")
                self.assertIsNotNone(out["finishedAt"])

                meta = out["imageMetadata"]
                self.assertIsNotNone(meta)
                self.assertEqual(meta["format"], fmt)
                self.assertEqual(meta["mimeType"], mime)
                self.assertEqual(meta["width"], w)
                self.assertEqual(meta["height"], h)
                self.assertEqual(meta["colorMode"], color)
                self.assertEqual(meta["pageCount"], pages)

                if exif_key is None:
                    self.assertEqual(meta["exif"], {})
                else:
                    self.assertIn(exif_key, meta["exif"])
                    val = meta["exif"][exif_key]
                    self.assertIsInstance(val, str)
                    self.assertNotIn("\x07", val)
                    self.assertNotIn("\r", val)
                    self.assertNotIn("<script", val.lower())

                # finishedAt parity between asset lookup and task_jobs record
                job_meta = jobs.get_job_meta(out["jobId"])
                asset_view = controller.get_asset(out["assetId"], job_port=jobs)
                self.assertIsNotNone(job_meta)
                self.assertIsNotNone(asset_view)
                self.assertEqual(asset_view["finishedAt"], job_meta["finishedAt"])

    def test_missing_exif_is_explicitly_empty_not_invented(self) -> None:
        extractor = BoundedImageMetadataExtractor()
        png = _make_png_bytes(16, 16, 2, exif_model=None)
        meta = extractor.inspect_image(
            asset_id="asset-0000000000000001",
            image_bytes=png,
            expected_sha256=hashlib.sha256(png).hexdigest(),
        )
        self.assertEqual(meta.format, ImageFormat.PNG)
        self.assertEqual(meta.exif, {})

    def test_spoofed_mime_bomb_and_tiff_page_limit_rejected_before_writing_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            blob_store = _CountingBlobStore(Path(tmp))
            controller = MediaVerticalSliceController(
                blob_store=blob_store,
                image_extractor=BoundedImageMetadataExtractor(max_pages=4),
            )
            audit = _RecordingAudit()
            jobs = InMemoryMediaJobAdapter()

            # Spoofed HTML renamed as .jpg
            spoofed_b64 = base64.b64encode(b"<html><body>not an image</body></html>").decode("ascii")
            with self.assertRaises(InvalidImageError) as spoof_ctx:
                decode_media_base64(spoofed_b64)
            self.assertEqual(spoof_ctx.exception.code, "UNSUPPORTED_MEDIA_FORMAT")

            # Decompression bomb PNG header (20000x20000)
            bomb_png = _make_png_bytes(20_000, 20_000, 2)
            with self.assertRaises(MediaIngestHttpError) as bomb_ctx:
                controller.ingest_image(
                    filename="bomb.png",
                    image_bytes=bomb_png,
                    asset_origin=AssetOrigin.ORIGINAL,
                    classification_rank=1,
                    actor="analyst.one",
                    audit_port=audit,
                    job_port=jobs,
                )
            self.assertEqual(bomb_ctx.exception.status_code, 422)
            self.assertEqual(bomb_ctx.exception.code, "IMAGE_BOMB_DETECTED")

            # Multi-page TIFF exceeding max_pages=4
            too_many_tiff = _make_tiff_bytes(pages=[(32, 32)] * 5)
            with self.assertRaises(MediaIngestHttpError) as pages_ctx:
                controller.ingest_image(
                    filename="many.tif",
                    image_bytes=too_many_tiff,
                    asset_origin=AssetOrigin.ORIGINAL,
                    classification_rank=1,
                    actor="analyst.one",
                    audit_port=audit,
                    job_port=jobs,
                )
            self.assertEqual(pages_ctx.exception.status_code, 422)
            self.assertEqual(pages_ctx.exception.code, "IMAGE_TOO_MANY_PAGES")

            # Zero bytes written & zero audit events emitted for rejected inputs
            self.assertEqual(blob_store.put_calls, 0)
            self.assertEqual(len(audit.events), 0)

    def test_audit_fail_closed_and_promotion_blocked_and_synthetic_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            blob_store = _CountingBlobStore(Path(tmp))
            controller = MediaVerticalSliceController(blob_store=blob_store)
            jobs = InMemoryMediaJobAdapter()
            png = _make_png_bytes(40, 30, 2)

            # Fail-closed MEDIA_RECEIVED -> 503 AUDIT_LOG_FAILED, 0 bytes written
            failing_audit = _RecordingAudit(fail_on_event="MEDIA_RECEIVED")
            with self.assertRaises(MediaIngestHttpError) as aud_ctx:
                controller.ingest_image(
                    filename="audit-fail.png",
                    image_bytes=png,
                    asset_origin=AssetOrigin.ORIGINAL,
                    classification_rank=1,
                    actor="analyst.one",
                    audit_port=failing_audit,
                    job_port=jobs,
                )
            self.assertEqual(aud_ctx.exception.status_code, 503)
            self.assertEqual(aud_ctx.exception.code, "AUDIT_LOG_FAILED")
            self.assertEqual(blob_store.put_calls, 0)

            # Normal SYNTHETIC ingest -> excluded from operational search + promotion blocked 409
            ok_audit = _RecordingAudit()
            ingested = controller.ingest_image(
                filename="simulado.png",
                image_bytes=png,
                asset_origin=AssetOrigin.SYNTHETIC,
                classification_rank=1,
                actor="analyst.one",
                audit_port=ok_audit,
                job_port=jobs,
            )
            self.assertTrue(ingested["isSynthetic"])
            self.assertIn("FICTÍCIO", ingested["badges"])
            self.assertFalse(ingested["eligibleForOperationalSearch"])

            controller.record_human_validation(
                asset_id=ingested["assetId"],
                validator_actor="supervisor.one",
                note="Validado em teste forense.",
            )
            with self.assertRaises(MediaIngestHttpError) as promo_ctx:
                controller.attempt_promotion(
                    asset_id=ingested["assetId"],
                    actor="analyst.one",
                    actor_authorized=True,
                    actor_max_rank=3,
                    human_validated=False,
                    audit_port=ok_audit,
                )
            self.assertEqual(promo_ctx.exception.status_code, 409)
            self.assertEqual(promo_ctx.exception.code, "PROMOTION_REQUIRES_PERSISTED_STORAGE")

    def test_cross_worker_dedup_and_corrupted_state_json_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            png = _make_png_bytes(80, 60, 2, exif_model="Camera-A")
            ctx = multiprocessing.get_context("fork")
            queue: multiprocessing.Queue = ctx.Queue()
            p1 = ctx.Process(target=_mp_ingest_worker, args=(tmp, png, queue))
            p2 = ctx.Process(target=_mp_ingest_worker, args=(tmp, png, queue))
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

            # Record human validation and then corrupt/truncate state.json
            store = EphemeralLocalBlobStore(Path(tmp))
            controller = MediaVerticalSliceController(blob_store=store)
            controller.record_human_validation(
                asset_id=r1["assetId"],
                validator_actor="reviewer.one",
                note="Verificação forense concluída.",
            )
            state_path = Path(tmp) / ".locks" / "state.json"
            bak_path = Path(tmp) / ".locks" / "state.json.bak"
            self.assertTrue(state_path.exists())
            self.assertTrue(bak_path.exists())
            state_path.write_text("{corrupted-truncated", encoding="utf-8")

            # Reloaded controller recovers both asset dedup AND humanValidations from state.json.bak
            reloaded = MediaVerticalSliceController(blob_store=EphemeralLocalBlobStore(Path(tmp)))
            recovered_asset = reloaded.get_asset(r1["assetId"], job_port=InMemoryMediaJobAdapter())
            self.assertIsNotNone(recovered_asset)
            self.assertEqual(recovered_asset["mediaKind"], "IMAGE")
            # Confirm human validation survived corruption via attempt_promotion reaching EPHEMERAL barrier (not HUMAN_VALIDATION)
            with self.assertRaises(MediaIngestHttpError) as rec_promo:
                reloaded.attempt_promotion(
                    asset_id=r1["assetId"],
                    actor="analyst.two",
                    actor_authorized=True,
                    actor_max_rank=3,
                    human_validated=False,
                    audit_port=_RecordingAudit(),
                )
            self.assertEqual(rec_promo.exception.status_code, 409)
            self.assertEqual(rec_promo.exception.code, "PROMOTION_REQUIRES_PERSISTED_STORAGE")

            # Deduplication still matches recovered assetId after corruption repair
            reingested = reloaded.ingest_image(
                filename="evidencia-repetida.png",
                image_bytes=png,
                asset_origin=AssetOrigin.ORIGINAL,
                classification_rank=1,
                actor="analyst.two",
                audit_port=_RecordingAudit(),
                job_port=InMemoryMediaJobAdapter(),
            )
            self.assertTrue(reingested["deduplicated"])
            self.assertEqual(reingested["assetId"], r1["assetId"])

            # state.json itself is repaired as valid JSON
            repaired = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertIn(r1["assetId"], repaired["byAssetId"])
            self.assertIn(r1["assetId"], repaired["humanValidations"])

    def test_apply_resource_limits_in_isolated_subprocess(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import sys; sys.path.insert(0, 'backend'); "
                    "from app.media.infrastructure.adapters.image_metadata_extractor import apply_resource_limits; "
                    "assert apply_resource_limits(cpu_seconds=3, max_fsize_bytes=2*1024*1024) is True"
                ),
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(callable(apply_resource_limits))

    def test_webp_riff_overflow_png_crc_and_missing_iend_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            blob_store = _CountingBlobStore(Path(tmp))
            controller = MediaVerticalSliceController(blob_store=blob_store)
            audit = _RecordingAudit()
            jobs = InMemoryMediaJobAdapter()

            # 1) WebP RIFF size trailing overflow: riff_size = len(data) - 7 (1 byte past buffer)
            valid_webp = bytearray(_make_webp_vp8x_bytes(64, 48))
            overflow_riff_size = len(valid_webp) - 7
            struct.pack_into("<I", valid_webp, 4, overflow_riff_size)
            with self.assertRaises(MediaIngestHttpError) as riff_ctx:
                controller.ingest_image(
                    filename="overflow.webp",
                    image_bytes=bytes(valid_webp),
                    asset_origin=AssetOrigin.ORIGINAL,
                    classification_rank=1,
                    actor="analyst.one",
                    audit_port=audit,
                    job_port=jobs,
                )
            self.assertEqual(riff_ctx.exception.status_code, 422)
            self.assertEqual(riff_ctx.exception.code, "MALFORMED_IMAGE")

            # 2) Corrupted PNG chunk CRC-32 checksum
            bad_crc_png = bytearray(_make_png_bytes(32, 24, 2))
            bad_crc_png[29] ^= 0xFF  # flip last byte of IHDR CRC-32
            with self.assertRaises(MediaIngestHttpError) as crc_ctx:
                controller.ingest_image(
                    filename="bad-crc.png",
                    image_bytes=bytes(bad_crc_png),
                    asset_origin=AssetOrigin.ORIGINAL,
                    classification_rank=1,
                    actor="analyst.one",
                    audit_port=audit,
                    job_port=jobs,
                )
            self.assertEqual(crc_ctx.exception.status_code, 422)
            self.assertEqual(crc_ctx.exception.code, "MALFORMED_IMAGE")

            # 3) Valid IHDR CRC-32 but missing IEND terminator chunk
            valid_png = _make_png_bytes(32, 24, 2)
            no_iend_png = valid_png[:-12]  # drop exact 12-byte IEND chunk
            with self.assertRaises(MediaIngestHttpError) as iend_ctx:
                controller.ingest_image(
                    filename="no-iend.png",
                    image_bytes=no_iend_png,
                    asset_origin=AssetOrigin.ORIGINAL,
                    classification_rank=1,
                    actor="analyst.one",
                    audit_port=audit,
                    job_port=jobs,
                )
            self.assertEqual(iend_ctx.exception.status_code, 422)
            self.assertEqual(iend_ctx.exception.code, "MALFORMED_IMAGE")

            self.assertEqual(blob_store.put_calls, 0)
            self.assertEqual(len(audit.events), 0)


if __name__ == "__main__":
    unittest.main()

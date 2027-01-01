"""Offline unit & security tests for local TesseractOcrEngine adapter (TD-01.L1)."""
from __future__ import annotations

import ast
import hashlib
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

from backend.app.media.domain.contracts import (
    BlobIntegrityError,
    ExtractionStatus,
    ExtractorMode,
)
from backend.app.media.infrastructure.adapters.tesseract_ocr import TesseractOcrEngine

ADAPTER_PATH = (
    Path(__file__).resolve().parents[1]
    / "app"
    / "media"
    / "infrastructure"
    / "adapters"
    / "tesseract_ocr.py"
)
MINIMAL_PDF = b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n"
MINIMAL_PDF_SHA256 = hashlib.sha256(MINIMAL_PDF).hexdigest()
MINIMAL_PNG = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
MINIMAL_PNG_SHA256 = hashlib.sha256(MINIMAL_PNG).hexdigest()
FORBIDDEN_NETWORK_IMPORTS = frozenset(
    {"urllib", "http", "requests", "httpx", "socket", "openai", "google", "anthropic", "boto3"}
)


class _CompletedProc:
    def __init__(self, returncode: int = 0, stdout: object = "", stderr: object = "") -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class TesseractOcrAdapterTests(unittest.TestCase):
    def test_adapter_has_no_network_imports_no_shell_true_and_no_runtime_asserts(self) -> None:
        source = ADAPTER_PATH.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(ADAPTER_PATH))
        self.assertEqual([n for n in ast.walk(tree) if isinstance(n, ast.Assert)], [])

        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported & FORBIDDEN_NETWORK_IMPORTS, set())

        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant):
                        self.assertIs(kw.value.value, False)

    def test_rejects_invalid_language_dpi_and_sha256_mismatch(self) -> None:
        with self.assertRaises(ValueError):
            TesseractOcrEngine(lang="por;rm -rf /")
        with self.assertRaises(ValueError):
            TesseractOcrEngine(lang="../por")
        with self.assertRaises(ValueError):
            TesseractOcrEngine(dpi=10)
        with self.assertRaises(ValueError):
            TesseractOcrEngine(dpi=True)  # type: ignore[arg-type]

        engine = TesseractOcrEngine(tesseract_bin="", pdftoppm_bin="", gs_bin="")
        with self.assertRaises(BlobIntegrityError):
            engine.ocr_pages(
                asset_id="asset-1",
                pdf_bytes=MINIMAL_PDF,
                expected_sha256="not-a-sha",
                page_numbers=(1,),
            )
        with self.assertRaises(BlobIntegrityError):
            engine.ocr_pages(
                asset_id="asset-1",
                pdf_bytes=MINIMAL_PDF,
                expected_sha256="0" * 64,
                page_numbers=(1,),
            )

    def test_returns_not_configured_when_tesseract_binary_missing(self) -> None:
        engine = TesseractOcrEngine(tesseract_bin="", pdftoppm_bin="", gs_bin="")
        res = engine.ocr_pages(
            asset_id="asset-miss-bin",
            pdf_bytes=MINIMAL_PDF,
            expected_sha256=MINIMAL_PDF_SHA256,
            page_numbers=(1,),
        )
        self.assertEqual(res.extractor_mode, ExtractorMode.NONE)
        self.assertEqual(res.extraction_status, ExtractionStatus.NOT_CONFIGURED)
        self.assertEqual(res.error_code, "TESSERACT_NOT_INSTALLED")
        self.assertEqual(res.pages, ())
        self.assertEqual(res.source_sha256, MINIMAL_PDF_SHA256)

    def test_returns_not_configured_when_language_or_rasterizer_missing(self) -> None:
        fake_bin = str(ADAPTER_PATH)  # Existing file path to pass .is_file() check under mocked subprocess.
        engine = TesseractOcrEngine(tesseract_bin=fake_bin, pdftoppm_bin="", gs_bin="", lang="por")

        def _fake_run_no_por(cmd, **kwargs):
            if "--version" in cmd:
                return _CompletedProc(0, stdout="tesseract 5.3.4\n")
            if "--list-langs" in cmd:
                return _CompletedProc(0, stdout="List of available languages (1):\neng\n")
            return _CompletedProc(1, stdout="")

        with patch("backend.app.media.infrastructure.adapters.tesseract_ocr.subprocess.run", side_effect=_fake_run_no_por):
            res = engine.ocr_pages(
                asset_id="asset-miss-lang",
                pdf_bytes=MINIMAL_PDF,
                expected_sha256=MINIMAL_PDF_SHA256,
                page_numbers=(1,),
            )
        self.assertEqual(res.extraction_status, ExtractionStatus.NOT_CONFIGURED)
        self.assertEqual(res.extractor_mode, ExtractorMode.NONE)
        self.assertEqual(res.error_code, "TESSERACT_LANG_MISSING")

        def _fake_run_with_por(cmd, **kwargs):
            if "--version" in cmd:
                return _CompletedProc(0, stdout="tesseract 5.3.4\n")
            if "--list-langs" in cmd:
                return _CompletedProc(0, stdout="List of available languages (1):\npor\n")
            return _CompletedProc(1, stdout="")

        with patch("backend.app.media.infrastructure.adapters.tesseract_ocr.subprocess.run", side_effect=_fake_run_with_por):
            res_no_rast = engine.ocr_pages(
                asset_id="asset-miss-rast",
                pdf_bytes=MINIMAL_PDF,
                expected_sha256=MINIMAL_PDF_SHA256,
                page_numbers=(1,),
            )
        self.assertEqual(res_no_rast.extraction_status, ExtractionStatus.NOT_CONFIGURED)
        self.assertEqual(res_no_rast.error_code, "PDF_RASTERIZER_NOT_INSTALLED")

    def test_empty_and_excessive_page_numbers_handled_honestly(self) -> None:
        engine = TesseractOcrEngine(tesseract_bin="", pdftoppm_bin="", gs_bin="", max_pages=2)
        empty = engine.ocr_pages(
            asset_id="asset-empty",
            pdf_bytes=MINIMAL_PDF,
            expected_sha256=MINIMAL_PDF_SHA256,
            page_numbers=(),
        )
        self.assertEqual(empty.extraction_status, ExtractionStatus.UNAVAILABLE)
        self.assertEqual(empty.error_code, "NO_PAGES_REQUESTED")

        too_many = engine.ocr_pages(
            asset_id="asset-many",
            pdf_bytes=MINIMAL_PDF,
            expected_sha256=MINIMAL_PDF_SHA256,
            page_numbers=(1, 2, 3),
        )
        self.assertEqual(too_many.extraction_status, ExtractionStatus.FAILED)
        self.assertEqual(too_many.error_code, "OCR_TOO_MANY_PAGES")

    def test_multi_page_pdf_partial_and_completed_with_minimal_env(self) -> None:
        fake_bin = str(ADAPTER_PATH)
        engine = TesseractOcrEngine(
            tesseract_bin=fake_bin,
            pdftoppm_bin=fake_bin,
            gs_bin="",
            lang="por",
            dpi=200,
        )
        captured_envs: list[dict[str, str]] = []
        tess_outputs = iter([b"Relatorio oficial Angola", b"   \n"])

        def _fake_run(cmd, **kwargs):
            captured_envs.append(dict(kwargs.get("env") or {}))
            if "--version" in cmd:
                return _CompletedProc(0, stdout="tesseract 5.3.4\n")
            if "--list-langs" in cmd:
                return _CompletedProc(0, stdout="List of available languages (1):\npor\n")
            if "-png" in cmd:
                prefix = Path(cmd[-1])
                prefix.with_suffix(".png").write_bytes(MINIMAL_PNG)
                return _CompletedProc(0, stdout="")
            if "stdout" in cmd:
                self.assertIn("-l", cmd)
                self.assertIn("por", cmd)
                return _CompletedProc(0, stdout=next(tess_outputs))
            return _CompletedProc(1, stdout="")

        with patch("backend.app.media.infrastructure.adapters.tesseract_ocr.subprocess.run", side_effect=_fake_run):
            res = engine.ocr_pages(
                asset_id="asset-ok",
                pdf_bytes=MINIMAL_PDF,
                expected_sha256=MINIMAL_PDF_SHA256,
                page_numbers=(2, 1, 2),
            )
        self.assertEqual(res.extractor_mode, ExtractorMode.REAL)
        self.assertEqual(res.extraction_status, ExtractionStatus.PARTIAL)
        self.assertEqual(res.extractor_version, "tesseract 5.3.4")
        self.assertEqual([p.page_number for p in res.pages], [1, 2])
        self.assertEqual(res.pages[0].text, "Relatorio oficial Angola")
        self.assertTrue(res.pages[0].has_text)
        self.assertFalse(res.pages[1].has_text)
        self.assertEqual(res.source_sha256, MINIMAL_PDF_SHA256)
        for env in captured_envs:
            self.assertEqual(env.get("OMP_THREAD_LIMIT"), "1")
            self.assertNotIn("HTTP_PROXY", env)
            self.assertNotIn("HTTPS_PROXY", env)

    def test_timeout_output_cap_and_direct_image_ocr(self) -> None:
        fake_bin = str(ADAPTER_PATH)
        engine = TesseractOcrEngine(
            tesseract_bin=fake_bin,
            pdftoppm_bin="",
            gs_bin="",
            lang="por",
            max_output_bytes=1024,
        )

        with self.assertRaises(ValueError):
            engine.ocr_image(
                asset_id="img-bad",
                image_bytes=b"not-an-image",
                expected_sha256=hashlib.sha256(b"not-an-image").hexdigest(),
            )

        def _fake_timeout(cmd, **kwargs):
            if "--version" in cmd:
                return _CompletedProc(0, stdout="tesseract 5.3.4\n")
            if "--list-langs" in cmd:
                return _CompletedProc(0, stdout="por\n")
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=1.0)

        with patch("backend.app.media.infrastructure.adapters.tesseract_ocr.subprocess.run", side_effect=_fake_timeout):
            res_to = engine.ocr_image(
                asset_id="img-timeout",
                image_bytes=MINIMAL_PNG,
                expected_sha256=MINIMAL_PNG_SHA256,
            )
        self.assertEqual(res_to.extraction_status, ExtractionStatus.FAILED)
        self.assertEqual(res_to.error_code, "TESSERACT_TIMEOUT")

        def _fake_too_large(cmd, **kwargs):
            if "--version" in cmd:
                return _CompletedProc(0, stdout="tesseract 5.3.4\n")
            if "--list-langs" in cmd:
                return _CompletedProc(0, stdout="por\n")
            return _CompletedProc(0, stdout=b"x" * 2048)

        with patch("backend.app.media.infrastructure.adapters.tesseract_ocr.subprocess.run", side_effect=_fake_too_large):
            res_big = engine.ocr_image(
                asset_id="img-big",
                image_bytes=MINIMAL_PNG,
                expected_sha256=MINIMAL_PNG_SHA256,
            )
        self.assertEqual(res_big.extraction_status, ExtractionStatus.FAILED)
        self.assertEqual(res_big.error_code, "OCR_OUTPUT_TOO_LARGE")

        def _fake_empty(cmd, **kwargs):
            if "--version" in cmd:
                return _CompletedProc(0, stdout="tesseract 5.3.4\n")
            if "--list-langs" in cmd:
                return _CompletedProc(0, stdout="por\n")
            return _CompletedProc(0, stdout=b"   ")

        with patch("backend.app.media.infrastructure.adapters.tesseract_ocr.subprocess.run", side_effect=_fake_empty):
            res_empty = engine.ocr_image(
                asset_id="img-empty",
                image_bytes=MINIMAL_PNG,
                expected_sha256=MINIMAL_PNG_SHA256,
            )
        self.assertEqual(res_empty.extraction_status, ExtractionStatus.UNAVAILABLE)
        self.assertEqual(res_empty.error_code, "OCR_EMPTY_TEXT")

        def _fake_ok(cmd, **kwargs):
            if "--version" in cmd:
                return _CompletedProc(0, stdout="tesseract 5.3.4\n")
            if "--list-langs" in cmd:
                return _CompletedProc(0, stdout="por\n")
            return _CompletedProc(0, stdout="Luanda 2026".encode("utf-8"))

        with patch("backend.app.media.infrastructure.adapters.tesseract_ocr.subprocess.run", side_effect=_fake_ok):
            res_ok = engine.ocr_image(
                asset_id="img-ok",
                image_bytes=MINIMAL_PNG,
                expected_sha256=MINIMAL_PNG_SHA256,
            )
        self.assertEqual(res_ok.extraction_status, ExtractionStatus.COMPLETED)
        self.assertEqual(res_ok.extractor_mode, ExtractorMode.REAL)
        self.assertEqual(res_ok.pages[0].text, "Luanda 2026")


if __name__ == "__main__":
    unittest.main()

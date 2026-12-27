"""Real Ghostscript PDF text extractor adapter (`gs -sDEVICE=txtwrite`).

Security & integrity guarantees:
- Invokes `gs` strictly via argument list (never `shell=True`) with `-dSAFER`.
- Runs with sanitized minimal environment (no proxy/network variables).
- Enforces CPU/file-size resource limits, execution timeout, max input bytes,
  max page count, and max total extracted text bytes.
- Verifies SHA-256 before AND after extraction (`BlobIntegrityError` on mismatch).
- Preserves 1-indexed page boundaries explicitly without inventing content.
- Reports `NOT_CONFIGURED` if Ghostscript is missing, and `UNAVAILABLE`
  (`NO_NATIVE_TEXT_LAYER`) when all pages contain no extractable text.
"""

from __future__ import annotations

import hashlib
import os
import resource
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from ...domain.contracts import (
    BlobIntegrityError,
    ExtractionResult,
    ExtractionStatus,
    ExtractorMode,
    PageText,
)
from ...domain.policies import DEFAULT_MAX_PDF_BYTES, is_valid_sha256_hex, validate_pdf_bytes

_BASE14_FALLBACK_FONTS: tuple[tuple[str, str], ...] = (
    ("/Helvetica", "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf"),
    ("/Helvetica-Bold", "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf"),
    ("/Helvetica-Oblique", "/usr/share/fonts/truetype/liberation/LiberationSans-Italic.ttf"),
    ("/Helvetica-BoldOblique", "/usr/share/fonts/truetype/liberation/LiberationSans-BoldItalic.ttf"),
    ("/LiberationSans-Regular", "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf"),
    ("/Courier", "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf"),
    ("/Courier-Bold", "/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf"),
    ("/LiberationMono-Regular", "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf"),
    ("/Times-Roman", "/usr/share/fonts/truetype/liberation/LiberationSerif-Regular.ttf"),
    ("/Times-Bold", "/usr/share/fonts/truetype/liberation/LiberationSerif-Bold.ttf"),
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class GhostscriptPdfTextExtractor:
    """Native PDF text extractor backed by local Ghostscript `txtwrite` device."""

    extractor_name = "ghostscript-txtwrite"

    def __init__(
        self,
        *,
        gs_bin: str | None = None,
        timeout_seconds: float = 15.0,
        max_input_bytes: int = DEFAULT_MAX_PDF_BYTES,
        max_pages: int = 200,
        max_output_bytes: int = 4 * 1024 * 1024,
        cpu_limit_seconds: int = 15,
    ) -> None:
        self._gs_bin = gs_bin if gs_bin is not None else shutil.which("gs")
        self._timeout_seconds = max(0.2, float(timeout_seconds))
        self._max_input_bytes = max_input_bytes
        self._max_pages = max(1, int(max_pages))
        self._max_output_bytes = max(1024, int(max_output_bytes))
        self._cpu_limit_seconds = max(1, int(cpu_limit_seconds))

    def _minimal_env(self, cache_dir: str) -> dict[str, str]:
        return {
            "PATH": "/usr/bin:/bin",
            "HOME": cache_dir,
            "TMPDIR": cache_dir,
            "XDG_CACHE_HOME": cache_dir,
            "LC_ALL": "C.UTF-8",
        }

    def _detect_version(self) -> str | None:
        if not self._gs_bin or not Path(self._gs_bin).is_file():
            return None
        try:
            with tempfile.TemporaryDirectory(prefix="sinse-gs-ver-") as tmp_dir:
                proc = subprocess.run(
                    [self._gs_bin, "--version"],
                    capture_output=True,
                    text=True,
                    timeout=5.0,
                    env=self._minimal_env(tmp_dir),
                    check=False,
                )
        except (OSError, subprocess.SubprocessError):
            return None
        version = (proc.stdout or "").strip()
        if proc.returncode != 0 or not version:
            return None
        return version[:64]

    def _write_fallback_fontmap(self, work_dir: Path) -> list[str]:
        lines: list[str] = []
        font_dirs: list[str] = []
        for alias, ttf_path in _BASE14_FALLBACK_FONTS:
            if Path(ttf_path).is_file():
                lines.append(f"{alias} ({ttf_path}) ;")
                parent = str(Path(ttf_path).parent)
                if parent not in font_dirs:
                    font_dirs.append(parent)
        if not lines:
            return []
        (work_dir / "Fontmap.GS").write_text("\n".join(lines) + "\n", encoding="utf-8")
        args = [f"-I{work_dir}"]
        if font_dirs:
            args.append(f"-sFONTPATH={':'.join(font_dirs)}")
        return args

    def _make_preexec_limits(self):
        cpu_limit = self._cpu_limit_seconds
        fsize_limit = max(self._max_output_bytes, 2 * 1024 * 1024)

        def _apply() -> None:
            resource.setrlimit(resource.RLIMIT_CPU, (cpu_limit, cpu_limit))
            resource.setrlimit(resource.RLIMIT_FSIZE, (fsize_limit, fsize_limit))

        return _apply

    def extract_text(
        self,
        *,
        asset_id: str,
        pdf_bytes: bytes,
        expected_sha256: str,
    ) -> ExtractionResult:
        if not is_valid_sha256_hex(expected_sha256):
            raise BlobIntegrityError("SHA-256 esperado inválido.", code="INVALID_SHA256")
        validate_pdf_bytes(pdf_bytes, max_bytes=self._max_input_bytes)

        actual_sha256 = _sha256_hex(pdf_bytes)
        if actual_sha256 != expected_sha256:
            raise BlobIntegrityError(
                "SHA-256 dos bytes PDF diverge do hash esperado antes da extracção.",
                code="READ_BACK_SHA256_MISMATCH",
            )

        version = self._detect_version()
        if not version or not self._gs_bin:
            return ExtractionResult(
                source_asset_id=asset_id,
                source_sha256=actual_sha256,
                extractor_mode=ExtractorMode.NONE,
                extraction_status=ExtractionStatus.NOT_CONFIGURED,
                extractor_name=self.extractor_name,
                extractor_version="unavailable",
                pages=(),
                page_count=0,
                extracted_char_count=0,
                processed_at=_utc_now_iso(),
                error_code="GS_NOT_INSTALLED",
                error_detail="Ghostscript não está disponível neste ambiente.",
            )

        with tempfile.TemporaryDirectory(prefix="sinse-gs-pdf-") as tmp_dir:
            work_dir = Path(tmp_dir)
            input_path = work_dir / "input.pdf"
            input_path.write_bytes(pdf_bytes)
            out_pattern = str(work_dir / "page-%06d.txt")

            font_args = self._write_fallback_fontmap(work_dir)
            cmd = [
                self._gs_bin,
                "-dSAFER",
                "-dBATCH",
                "-dNOPAUSE",
                "-dQUIET",
                f"-dLastPage={self._max_pages + 1}",
                *font_args,
                "-sDEVICE=txtwrite",
                f"-sOutputFile={out_pattern}",
                str(input_path),
            ]

            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=self._timeout_seconds,
                    env=self._minimal_env(tmp_dir),
                    cwd=tmp_dir,
                    preexec_fn=self._make_preexec_limits(),
                    check=False,
                )
            except subprocess.TimeoutExpired:
                return ExtractionResult(
                    source_asset_id=asset_id,
                    source_sha256=actual_sha256,
                    extractor_mode=ExtractorMode.REAL,
                    extraction_status=ExtractionStatus.FAILED,
                    extractor_name=self.extractor_name,
                    extractor_version=version,
                    pages=(),
                    page_count=0,
                    extracted_char_count=0,
                    processed_at=_utc_now_iso(),
                    error_code="GS_TIMEOUT",
                    error_detail=f"Extracção excedeu o timeout de {self._timeout_seconds:.1f}s.",
                )
            except OSError as exc:
                return ExtractionResult(
                    source_asset_id=asset_id,
                    source_sha256=actual_sha256,
                    extractor_mode=ExtractorMode.REAL,
                    extraction_status=ExtractionStatus.FAILED,
                    extractor_name=self.extractor_name,
                    extractor_version=version,
                    pages=(),
                    page_count=0,
                    extracted_char_count=0,
                    processed_at=_utc_now_iso(),
                    error_code="GS_EXEC_ERROR",
                    error_detail=f"Falha ao executar Ghostscript: {exc.__class__.__name__}.",
                )

            # Post-extraction read-back integrity guard on the input file.
            post_sha256 = _sha256_hex(input_path.read_bytes())
            if post_sha256 != expected_sha256:
                raise BlobIntegrityError(
                    "SHA-256 do ficheiro de entrada divergiu após a extracção.",
                    code="READ_BACK_SHA256_MISMATCH",
                )

            if proc.returncode != 0:
                return ExtractionResult(
                    source_asset_id=asset_id,
                    source_sha256=actual_sha256,
                    extractor_mode=ExtractorMode.REAL,
                    extraction_status=ExtractionStatus.FAILED,
                    extractor_name=self.extractor_name,
                    extractor_version=version,
                    pages=(),
                    page_count=0,
                    extracted_char_count=0,
                    processed_at=_utc_now_iso(),
                    error_code="GS_NONZERO_EXIT",
                    error_detail=f"Ghostscript terminou com código {proc.returncode}.",
                )

            page_files = sorted(work_dir.glob("page-*.txt"))
            if len(page_files) > self._max_pages:
                return ExtractionResult(
                    source_asset_id=asset_id,
                    source_sha256=actual_sha256,
                    extractor_mode=ExtractorMode.REAL,
                    extraction_status=ExtractionStatus.FAILED,
                    extractor_name=self.extractor_name,
                    extractor_version=version,
                    pages=(),
                    page_count=len(page_files),
                    extracted_char_count=0,
                    processed_at=_utc_now_iso(),
                    error_code="PDF_TOO_MANY_PAGES",
                    error_detail=f"PDF excede o limite máximo de {self._max_pages} páginas.",
                )

            pages: list[PageText] = []
            total_output_bytes = 0
            total_chars = 0
            pages_with_text = 0

            for idx, page_file in enumerate(page_files, start=1):
                raw = page_file.read_bytes()
                total_output_bytes += len(raw)
                if total_output_bytes > self._max_output_bytes:
                    return ExtractionResult(
                        source_asset_id=asset_id,
                        source_sha256=actual_sha256,
                        extractor_mode=ExtractorMode.REAL,
                        extraction_status=ExtractionStatus.FAILED,
                        extractor_name=self.extractor_name,
                        extractor_version=version,
                        pages=(),
                        page_count=len(page_files),
                        extracted_char_count=total_chars,
                        processed_at=_utc_now_iso(),
                        error_code="EXTRACTION_OUTPUT_TOO_LARGE",
                        error_detail=(
                            f"Saída extraída excede o limite de {self._max_output_bytes} bytes."
                        ),
                    )
                text = raw.decode("utf-8", errors="replace").replace("\xa0", " ")
                stripped_len = len(text.strip())
                has_text = stripped_len > 0
                if has_text:
                    pages_with_text += 1
                total_chars += len(text)
                pages.append(
                    PageText(
                        page_number=idx,
                        text=text,
                        char_count=len(text),
                        has_text=has_text,
                    )
                )

            if not pages:
                return ExtractionResult(
                    source_asset_id=asset_id,
                    source_sha256=actual_sha256,
                    extractor_mode=ExtractorMode.REAL,
                    extraction_status=ExtractionStatus.FAILED,
                    extractor_name=self.extractor_name,
                    extractor_version=version,
                    pages=(),
                    page_count=0,
                    extracted_char_count=0,
                    processed_at=_utc_now_iso(),
                    error_code="MALFORMED_PDF",
                    error_detail="PDF inválido, corrompido ou truncado (nenhuma página processada).",
                )

            if pages_with_text == 0:
                return ExtractionResult(
                    source_asset_id=asset_id,
                    source_sha256=actual_sha256,
                    extractor_mode=ExtractorMode.REAL,
                    extraction_status=ExtractionStatus.UNAVAILABLE,
                    extractor_name=self.extractor_name,
                    extractor_version=version,
                    pages=tuple(pages),
                    page_count=len(pages),
                    extracted_char_count=0,
                    processed_at=_utc_now_iso(),
                    error_code="NO_NATIVE_TEXT_LAYER",
                    error_detail=(
                        "Nenhuma camada de texto nativo encontrada; requer motor de OCR configurado."
                    ),
                )

            status = (
                ExtractionStatus.COMPLETED
                if pages_with_text == len(pages)
                else ExtractionStatus.PARTIAL
            )
            return ExtractionResult(
                source_asset_id=asset_id,
                source_sha256=actual_sha256,
                extractor_mode=ExtractorMode.REAL,
                extraction_status=status,
                extractor_name=self.extractor_name,
                extractor_version=version,
                pages=tuple(pages),
                page_count=len(pages),
                extracted_char_count=total_chars,
                processed_at=_utc_now_iso(),
            )

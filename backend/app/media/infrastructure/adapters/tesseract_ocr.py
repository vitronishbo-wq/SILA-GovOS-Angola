"""Local on-premise Tesseract OCR adapter implementing the `OcrEngine` port (TD-01.L1).

Security & integrity guarantees:
- Strictly zero paid/external API calls and zero network access.
- Invokes `tesseract` and `pdftoppm`/`gs` strictly via argument lists (never `shell=True`).
- Runs with sanitized minimal environment (no proxy/network variables) and `OMP_THREAD_LIMIT=1`.
- Enforces CPU/file-size resource limits, per-call timeouts, max input bytes, max pages,
  bounded raster DPI, strict language code allowlist, and max total extracted text bytes.
- Verifies SHA-256 before AND after processing (`BlobIntegrityError` on mismatch).
- Fails honestly with `NOT_CONFIGURED` / `NONE` whenever `tesseract`, the requested language
  pack, or a local PDF rasterizer is missing — never fabricates or simulates OCR text.
"""

from __future__ import annotations

import hashlib
import re
import resource
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from ...domain.contracts import (
    BlobIntegrityError,
    ExtractionStatus,
    ExtractorMode,
    OcrResult,
    PageText,
)
from ...domain.policies import DEFAULT_MAX_PDF_BYTES, is_valid_sha256_hex, validate_pdf_bytes

_LANG_RE = re.compile(r"^[a-z]{3}(?:\+[a-z]{3})*$")
_DEFAULT_MAX_IMAGE_BYTES = 16 * 1024 * 1024
_IMAGE_MAGIC_EXT: tuple[tuple[bytes, str], ...] = (
    (b"\x89PNG\r\n\x1a\n", ".png"),
    (b"\xff\xd8\xff", ".jpg"),
    (b"II*\x00", ".tif"),
    (b"MM\x00*", ".tif"),
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _detect_image_extension(image_bytes: bytes) -> str | None:
    for magic, ext in _IMAGE_MAGIC_EXT:
        if image_bytes.startswith(magic):
            return ext
    return None


class TesseractOcrEngine:
    """Fail-honest local Tesseract OCR adapter (on-premise, zero external APIs)."""

    extractor_name = "tesseract-local"

    def __init__(
        self,
        *,
        tesseract_bin: str | None = None,
        pdftoppm_bin: str | None = None,
        gs_bin: str | None = None,
        lang: str = "por",
        dpi: int = 200,
        timeout_seconds: float = 15.0,
        max_input_bytes: int = DEFAULT_MAX_PDF_BYTES,
        max_image_bytes: int = _DEFAULT_MAX_IMAGE_BYTES,
        max_pages: int = 50,
        max_output_bytes: int = 4 * 1024 * 1024,
        cpu_limit_seconds: int = 15,
    ) -> None:
        cleaned_lang = (lang or "").strip().lower()
        if not _LANG_RE.match(cleaned_lang):
            raise ValueError(
                f"Código de idioma OCR inválido: {lang!r}. Use códigos ISO 639-2/T (ex.: 'por' ou 'por+eng')."
            )
        if isinstance(dpi, bool) or not isinstance(dpi, int) or not (72 <= dpi <= 400):
            raise ValueError("dpi de rasterização deve ser inteiro entre 72 e 400.")
        if isinstance(max_pages, bool) or not isinstance(max_pages, int) or max_pages < 1:
            raise ValueError("max_pages deve ser inteiro >= 1.")

        self._tesseract_bin = tesseract_bin if tesseract_bin is not None else shutil.which("tesseract")
        self._pdftoppm_bin = pdftoppm_bin if pdftoppm_bin is not None else shutil.which("pdftoppm")
        self._gs_bin = gs_bin if gs_bin is not None else shutil.which("gs")
        self._lang = cleaned_lang
        self._requested_langs = tuple(cleaned_lang.split("+"))
        self._dpi = dpi
        self._timeout_seconds = max(0.2, float(timeout_seconds))
        self._max_input_bytes = max(1024, int(max_input_bytes))
        self._max_image_bytes = max(1024, int(max_image_bytes))
        self._max_pages = min(200, max_pages)
        self._max_output_bytes = max(1024, int(max_output_bytes))
        self._cpu_limit_seconds = max(1, int(cpu_limit_seconds))

    def _minimal_env(self, work_dir: str) -> dict[str, str]:
        return {
            "PATH": "/usr/bin:/bin",
            "HOME": work_dir,
            "TMPDIR": work_dir,
            "XDG_CACHE_HOME": work_dir,
            "LC_ALL": "C.UTF-8",
            "OMP_THREAD_LIMIT": "1",
        }

    def _make_preexec_limits(self):
        cpu_limit = self._cpu_limit_seconds
        fsize_limit = max(self._max_output_bytes * 4, 16 * 1024 * 1024)

        def _apply() -> None:
            resource.setrlimit(resource.RLIMIT_CPU, (cpu_limit, cpu_limit))
            resource.setrlimit(resource.RLIMIT_FSIZE, (fsize_limit, fsize_limit))

        return _apply

    def _not_configured(
        self,
        *,
        asset_id: str,
        source_sha256: str,
        error_code: str,
        error_detail: str,
        version: str = "unavailable",
    ) -> OcrResult:
        return OcrResult(
            source_asset_id=asset_id,
            source_sha256=source_sha256,
            extractor_mode=ExtractorMode.NONE,
            extraction_status=ExtractionStatus.NOT_CONFIGURED,
            extractor_name=self.extractor_name,
            extractor_version=version,
            pages=(),
            processed_at=_utc_now_iso(),
            error_code=error_code,
            error_detail=error_detail,
        )

    def _failed(
        self,
        *,
        asset_id: str,
        source_sha256: str,
        version: str,
        error_code: str,
        error_detail: str,
    ) -> OcrResult:
        return OcrResult(
            source_asset_id=asset_id,
            source_sha256=source_sha256,
            extractor_mode=ExtractorMode.REAL,
            extraction_status=ExtractionStatus.FAILED,
            extractor_name=self.extractor_name,
            extractor_version=version,
            pages=(),
            processed_at=_utc_now_iso(),
            error_code=error_code,
            error_detail=error_detail,
        )

    def _detect_version(self) -> str | None:
        if not self._tesseract_bin or not Path(self._tesseract_bin).is_file():
            return None
        try:
            with tempfile.TemporaryDirectory(prefix="sinse-tess-ver-") as tmp_dir:
                proc = subprocess.run(
                    [self._tesseract_bin, "--version"],
                    capture_output=True,
                    text=True,
                    timeout=5.0,
                    env=self._minimal_env(tmp_dir),
                    check=False,
                )
        except (OSError, subprocess.SubprocessError):
            return None
        first_line = ((proc.stdout or "") or (proc.stderr or "")).strip().splitlines()
        if proc.returncode != 0 or not first_line:
            return None
        return first_line[0].strip()[:64]

    def _list_available_langs(self) -> frozenset[str] | None:
        if not self._tesseract_bin or not Path(self._tesseract_bin).is_file():
            return None
        try:
            with tempfile.TemporaryDirectory(prefix="sinse-tess-lang-") as tmp_dir:
                proc = subprocess.run(
                    [self._tesseract_bin, "--list-langs"],
                    capture_output=True,
                    text=True,
                    timeout=5.0,
                    env=self._minimal_env(tmp_dir),
                    check=False,
                )
        except (OSError, subprocess.SubprocessError):
            return None
        if proc.returncode != 0:
            return None
        langs: set[str] = set()
        for line in (proc.stdout or "").splitlines():
            token = line.strip().lower()
            if token and not token.startswith("list of available languages"):
                langs.add(token)
        return frozenset(langs)

    def _normalize_page_numbers(self, page_numbers: tuple[int, ...]) -> tuple[int, ...]:
        seen: set[int] = set()
        ordered: list[int] = []
        for num in page_numbers:
            if isinstance(num, bool) or not isinstance(num, int) or num < 1:
                raise ValueError(f"Número de página inválido para OCR: {num!r}.")
            if num not in seen:
                seen.add(num)
                ordered.append(num)
        ordered.sort()
        return tuple(ordered)

    def _rasterize_pdf_page(
        self,
        *,
        input_pdf: Path,
        output_prefix: Path,
        page_number: int,
        tmp_dir: str,
    ) -> tuple[Path | None, str | None, str | None]:
        """Rasterize a single 1-indexed PDF page to PNG using `pdftoppm` or Ghostscript."""
        if self._pdftoppm_bin and Path(self._pdftoppm_bin).is_file():
            cmd = [
                self._pdftoppm_bin,
                "-png",
                "-r",
                str(self._dpi),
                "-f",
                str(page_number),
                "-l",
                str(page_number),
                "-singlefile",
                str(input_pdf),
                str(output_prefix),
            ]
            target_png = output_prefix.with_suffix(".png")
            label = "pdftoppm"
        elif self._gs_bin and Path(self._gs_bin).is_file():
            target_png = output_prefix.with_suffix(".png")
            cmd = [
                self._gs_bin,
                "-dSAFER",
                "-dBATCH",
                "-dNOPAUSE",
                "-dQUIET",
                "-sDEVICE=pnggray",
                f"-r{self._dpi}",
                f"-dFirstPage={page_number}",
                f"-dLastPage={page_number}",
                f"-sOutputFile={target_png}",
                str(input_pdf),
            ]
            label = "gs"
        else:
            return None, "PDF_RASTERIZER_NOT_INSTALLED", "Nenhum rasterizador PDF local (pdftoppm/gs) disponível."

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
            return None, "PDF_RASTERIZE_TIMEOUT", f"Rasterização da página {page_number} excedeu o timeout."
        except OSError as exc:
            return None, "PDF_RASTERIZE_ERROR", f"Falha ao executar {label}: {exc.__class__.__name__}."

        if proc.returncode != 0 or not target_png.is_file():
            return None, "PDF_RASTERIZE_FAILED", f"Rasterização da página {page_number} falhou ({label})."
        return target_png, None, None

    def _run_tesseract_on_image(
        self,
        *,
        image_path: Path,
        tmp_dir: str,
    ) -> tuple[str | None, str | None, str | None]:
        """Run `tesseract <image> stdout -l <lang>` strictly without shell or network."""
        if not self._tesseract_bin:
            return None, "TESSERACT_NOT_INSTALLED", "Tesseract não está disponível neste ambiente."
        cmd = [
            self._tesseract_bin,
            str(image_path),
            "stdout",
            "-l",
            self._lang,
            "--oem",
            "1",
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=False,
                timeout=self._timeout_seconds,
                env=self._minimal_env(tmp_dir),
                cwd=tmp_dir,
                preexec_fn=self._make_preexec_limits(),
                check=False,
            )
        except subprocess.TimeoutExpired:
            return None, "TESSERACT_TIMEOUT", f"OCR excedeu o timeout de {self._timeout_seconds:.1f}s."
        except OSError as exc:
            return None, "TESSERACT_EXEC_ERROR", f"Falha ao executar Tesseract: {exc.__class__.__name__}."

        if proc.returncode != 0:
            return None, "TESSERACT_NONZERO_EXIT", f"Tesseract terminou com código {proc.returncode}."

        raw_out = proc.stdout or b""
        if len(raw_out) > self._max_output_bytes:
            return (
                None,
                "OCR_OUTPUT_TOO_LARGE",
                f"Saída OCR excede o limite de {self._max_output_bytes} bytes.",
            )
        text = raw_out.decode("utf-8", errors="replace").replace("\xa0", " ")
        return text, None, None

    def _verify_runtime_ready(
        self,
        *,
        asset_id: str,
        source_sha256: str,
        require_pdf_rasterizer: bool,
    ) -> tuple[str | None, OcrResult | None]:
        version = self._detect_version()
        if not version or not self._tesseract_bin:
            return None, self._not_configured(
                asset_id=asset_id,
                source_sha256=source_sha256,
                error_code="TESSERACT_NOT_INSTALLED",
                error_detail="Motor OCR local Tesseract não está instalado neste ambiente.",
            )

        available_langs = self._list_available_langs()
        if available_langs is None:
            return None, self._not_configured(
                asset_id=asset_id,
                source_sha256=source_sha256,
                version=version,
                error_code="TESSERACT_LANG_CHECK_FAILED",
                error_detail="Não foi possível listar pacotes de idioma instalados no Tesseract.",
            )
        missing_langs = [code for code in self._requested_langs if code not in available_langs]
        if missing_langs:
            return None, self._not_configured(
                asset_id=asset_id,
                source_sha256=source_sha256,
                version=version,
                error_code="TESSERACT_LANG_MISSING",
                error_detail=f"Pacote(s) de idioma OCR ausente(s): {', '.join(missing_langs)}.",
            )

        if require_pdf_rasterizer:
            has_pdftoppm = bool(self._pdftoppm_bin and Path(self._pdftoppm_bin).is_file())
            has_gs = bool(self._gs_bin and Path(self._gs_bin).is_file())
            if not has_pdftoppm and not has_gs:
                return None, self._not_configured(
                    asset_id=asset_id,
                    source_sha256=source_sha256,
                    version=version,
                    error_code="PDF_RASTERIZER_NOT_INSTALLED",
                    error_detail="Rasterizador PDF local (pdftoppm ou gs) não está instalado neste ambiente.",
                )

        return version, None

    def ocr_pages(
        self,
        *,
        asset_id: str,
        pdf_bytes: bytes,
        expected_sha256: str,
        page_numbers: tuple[int, ...],
    ) -> OcrResult:
        if not is_valid_sha256_hex(expected_sha256):
            raise BlobIntegrityError("SHA-256 esperado inválido.", code="INVALID_SHA256")
        validate_pdf_bytes(pdf_bytes, max_bytes=self._max_input_bytes)

        actual_sha256 = _sha256_hex(pdf_bytes)
        if actual_sha256 != expected_sha256:
            raise BlobIntegrityError(
                "SHA-256 dos bytes PDF diverge do hash esperado antes do OCR.",
                code="READ_BACK_SHA256_MISMATCH",
            )

        normalized_pages = self._normalize_page_numbers(page_numbers)
        if not normalized_pages:
            return OcrResult(
                source_asset_id=asset_id,
                source_sha256=actual_sha256,
                extractor_mode=ExtractorMode.NONE,
                extraction_status=ExtractionStatus.UNAVAILABLE,
                extractor_name=self.extractor_name,
                extractor_version="unavailable",
                pages=(),
                processed_at=_utc_now_iso(),
                error_code="NO_PAGES_REQUESTED",
                error_detail="Nenhuma página indicada para OCR.",
            )
        if len(normalized_pages) > self._max_pages:
            return self._failed(
                asset_id=asset_id,
                source_sha256=actual_sha256,
                version="unavailable",
                error_code="OCR_TOO_MANY_PAGES",
                error_detail=f"Pedido OCR excede o limite máximo de {self._max_pages} páginas.",
            )

        version, not_ready = self._verify_runtime_ready(
            asset_id=asset_id,
            source_sha256=actual_sha256,
            require_pdf_rasterizer=True,
        )
        if not_ready is not None or version is None:
            return not_ready if not_ready is not None else self._not_configured(
                asset_id=asset_id,
                source_sha256=actual_sha256,
                error_code="TESSERACT_NOT_INSTALLED",
                error_detail="Motor OCR local Tesseract não está disponível neste ambiente.",
            )

        with tempfile.TemporaryDirectory(prefix="sinse-tess-ocr-") as tmp_dir:
            work_dir = Path(tmp_dir)
            input_pdf = work_dir / "input.pdf"
            input_pdf.write_bytes(pdf_bytes)

            pages: list[PageText] = []
            total_output_bytes = 0
            pages_with_text = 0

            for page_num in normalized_pages:
                png_path, err_code, err_detail = self._rasterize_pdf_page(
                    input_pdf=input_pdf,
                    output_prefix=work_dir / f"page-{page_num:06d}",
                    page_number=page_num,
                    tmp_dir=tmp_dir,
                )
                if err_code is not None or png_path is None:
                    return self._failed(
                        asset_id=asset_id,
                        source_sha256=actual_sha256,
                        version=version,
                        error_code=err_code or "PDF_RASTERIZE_FAILED",
                        error_detail=err_detail or "Falha ao rasterizar página PDF.",
                    )

                text, tess_code, tess_detail = self._run_tesseract_on_image(
                    image_path=png_path,
                    tmp_dir=tmp_dir,
                )
                try:
                    png_path.unlink(missing_ok=True)
                except OSError:
                    pass

                if tess_code is not None or text is None:
                    return self._failed(
                        asset_id=asset_id,
                        source_sha256=actual_sha256,
                        version=version,
                        error_code=tess_code or "TESSERACT_EXEC_ERROR",
                        error_detail=tess_detail or "Falha ao executar OCR.",
                    )

                total_output_bytes += len(text.encode("utf-8"))
                if total_output_bytes > self._max_output_bytes:
                    return self._failed(
                        asset_id=asset_id,
                        source_sha256=actual_sha256,
                        version=version,
                        error_code="OCR_OUTPUT_TOO_LARGE",
                        error_detail=f"Saída OCR total excede o limite de {self._max_output_bytes} bytes.",
                    )

                has_text = len(text.strip()) > 0
                if has_text:
                    pages_with_text += 1
                pages.append(
                    PageText(
                        page_number=page_num,
                        text=text,
                        char_count=len(text),
                        has_text=has_text,
                    )
                )

            post_sha256 = _sha256_hex(input_pdf.read_bytes())
            if post_sha256 != expected_sha256:
                raise BlobIntegrityError(
                    "SHA-256 do ficheiro PDF divergiu após o processamento OCR.",
                    code="READ_BACK_SHA256_MISMATCH",
                )

            if pages_with_text == 0:
                return OcrResult(
                    source_asset_id=asset_id,
                    source_sha256=actual_sha256,
                    extractor_mode=ExtractorMode.REAL,
                    extraction_status=ExtractionStatus.UNAVAILABLE,
                    extractor_name=self.extractor_name,
                    extractor_version=version,
                    pages=tuple(pages),
                    processed_at=_utc_now_iso(),
                    error_code="OCR_EMPTY_TEXT",
                    error_detail="OCR executado sem detectar texto legível nas páginas solicitadas.",
                )

            status = (
                ExtractionStatus.COMPLETED
                if pages_with_text == len(pages)
                else ExtractionStatus.PARTIAL
            )
            return OcrResult(
                source_asset_id=asset_id,
                source_sha256=actual_sha256,
                extractor_mode=ExtractorMode.REAL,
                extraction_status=status,
                extractor_name=self.extractor_name,
                extractor_version=version,
                pages=tuple(pages),
                processed_at=_utc_now_iso(),
            )

    def ocr_image(
        self,
        *,
        asset_id: str,
        image_bytes: bytes,
        expected_sha256: str,
    ) -> OcrResult:
        """Execute local OCR directly over PNG, JPEG, or TIFF bytes without external APIs."""
        if not is_valid_sha256_hex(expected_sha256):
            raise BlobIntegrityError("SHA-256 esperado inválido.", code="INVALID_SHA256")
        if not isinstance(image_bytes, (bytes, bytearray)) or len(image_bytes) == 0:
            raise ValueError("Bytes de imagem vazios ou inválidos.")
        if len(image_bytes) > self._max_image_bytes:
            raise ValueError(f"Imagem excede o limite máximo de {self._max_image_bytes} bytes.")
        raw_bytes = bytes(image_bytes)
        ext = _detect_image_extension(raw_bytes)
        if ext is None:
            raise ValueError("Formato de imagem não suportado para OCR (permitidos: PNG, JPEG, TIFF).")

        actual_sha256 = _sha256_hex(raw_bytes)
        if actual_sha256 != expected_sha256:
            raise BlobIntegrityError(
                "SHA-256 dos bytes de imagem diverge do hash esperado antes do OCR.",
                code="READ_BACK_SHA256_MISMATCH",
            )

        version, not_ready = self._verify_runtime_ready(
            asset_id=asset_id,
            source_sha256=actual_sha256,
            require_pdf_rasterizer=False,
        )
        if not_ready is not None or version is None:
            return not_ready if not_ready is not None else self._not_configured(
                asset_id=asset_id,
                source_sha256=actual_sha256,
                error_code="TESSERACT_NOT_INSTALLED",
                error_detail="Motor OCR local Tesseract não está disponível neste ambiente.",
            )

        with tempfile.TemporaryDirectory(prefix="sinse-tess-img-") as tmp_dir:
            img_path = Path(tmp_dir) / f"input{ext}"
            img_path.write_bytes(raw_bytes)

            text, err_code, err_detail = self._run_tesseract_on_image(
                image_path=img_path,
                tmp_dir=tmp_dir,
            )
            post_sha256 = _sha256_hex(img_path.read_bytes())
            if post_sha256 != expected_sha256:
                raise BlobIntegrityError(
                    "SHA-256 da imagem divergiu após o processamento OCR.",
                    code="READ_BACK_SHA256_MISMATCH",
                )

            if err_code is not None or text is None:
                return self._failed(
                    asset_id=asset_id,
                    source_sha256=actual_sha256,
                    version=version,
                    error_code=err_code or "TESSERACT_EXEC_ERROR",
                    error_detail=err_detail or "Falha ao executar OCR.",
                )

            has_text = len(text.strip()) > 0
            page = PageText(
                page_number=1,
                text=text,
                char_count=len(text),
                has_text=has_text,
            )
            if not has_text:
                return OcrResult(
                    source_asset_id=asset_id,
                    source_sha256=actual_sha256,
                    extractor_mode=ExtractorMode.REAL,
                    extraction_status=ExtractionStatus.UNAVAILABLE,
                    extractor_name=self.extractor_name,
                    extractor_version=version,
                    pages=(page,),
                    processed_at=_utc_now_iso(),
                    error_code="OCR_EMPTY_TEXT",
                    error_detail="OCR executado sem detectar texto legível na imagem.",
                )

            return OcrResult(
                source_asset_id=asset_id,
                source_sha256=actual_sha256,
                extractor_mode=ExtractorMode.REAL,
                extraction_status=ExtractionStatus.COMPLETED,
                extractor_name=self.extractor_name,
                extractor_version=version,
                pages=(page,),
                processed_at=_utc_now_iso(),
            )

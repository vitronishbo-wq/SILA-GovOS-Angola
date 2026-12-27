"""Executable adapters implementing pure media domain ports."""

from .ephemeral_blob_store import EphemeralLocalBlobStore
from .gs_pdf_extractor import GhostscriptPdfTextExtractor
from .unconfigured_ocr import UnconfiguredOcrEngine
from .unconfigured_transcriber import UnconfiguredTranscriber

__all__ = [
    "EphemeralLocalBlobStore",
    "GhostscriptPdfTextExtractor",
    "UnconfiguredOcrEngine",
    "UnconfiguredTranscriber",
]

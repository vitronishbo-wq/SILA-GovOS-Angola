"""Executable adapters implementing pure media domain ports."""

from .ephemeral_blob_store import EphemeralLocalBlobStore
from .gs_pdf_extractor import GhostscriptPdfTextExtractor
from .sqlalchemy_media_repository import SqlAlchemyMediaAssetRepository
from .storage_resolver import (
    DurableLocalBlobStore,
    assert_no_public_url,
    persist_media_asset_safely,
    resolve_media_blob_store,
)
from .tesseract_ocr import TesseractOcrEngine
from .unconfigured_ocr import UnconfiguredOcrEngine
from .unconfigured_transcriber import UnconfiguredTranscriber

__all__ = [
    "DurableLocalBlobStore",
    "EphemeralLocalBlobStore",
    "GhostscriptPdfTextExtractor",
    "SqlAlchemyMediaAssetRepository",
    "TesseractOcrEngine",
    "UnconfiguredOcrEngine",
    "UnconfiguredTranscriber",
    "assert_no_public_url",
    "persist_media_asset_safely",
    "resolve_media_blob_store",
]

"""Pure deterministic PT-AO Named Entity Recognition package (SINSE-NER-001).

Zero external LLM, database, or network dependencies.
"""

from .domain import (
    ANGOLAN_PROVINCES_LEI_14_24,
    CLASSIFICATION_BY_RANK,
    CLASSIFICATION_RANK,
    ENTITY_CATEGORIES,
    EXTRACTOR_VERSION,
    MAX_TEXT_LENGTH,
    ExtractedEntity,
    EntityProvenance,
    NerDomainError,
    NerExtractionReport,
    NerMultiDocumentReport,
    NerSourceDocument,
    extract_entities,
    extract_from_documents,
    filter_ner_result_for_clearance,
    load_angolan_geo_lexicon_from_seed,
    verify_extraction_reversibility,
)

__all__ = [
    "ANGOLAN_PROVINCES_LEI_14_24",
    "CLASSIFICATION_BY_RANK",
    "CLASSIFICATION_RANK",
    "ENTITY_CATEGORIES",
    "EXTRACTOR_VERSION",
    "MAX_TEXT_LENGTH",
    "EntityProvenance",
    "ExtractedEntity",
    "NerDomainError",
    "NerExtractionReport",
    "NerMultiDocumentReport",
    "NerSourceDocument",
    "extract_entities",
    "extract_from_documents",
    "filter_ner_result_for_clearance",
    "load_angolan_geo_lexicon_from_seed",
    "verify_extraction_reversibility",
]
